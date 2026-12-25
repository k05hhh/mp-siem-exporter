#!/usr/bin/env python3
"""MP SIEM R27 exporter: mpsiemlib authentication + EventsAPI on Core only."""
from __future__ import annotations
import csv, hashlib, json, queue, re, threading, time, traceback, shutil, os, platform, subprocess, copy
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

APP_DIR = Path(__file__).resolve().parent
DEFAULT_OUTPUT_DIR = Path.home() / "Documents" / "MP SIEM Exporter" / "exports"
DEFAULT_FIELDS = ["time", "text", "src.ip", "src.port", "assigned_src_ip", "assigned_src_port", "dst.ip", "dst.port", "object", "importance", "duration", "protocol", "action", "status", "count.bytes_in", "count.bytes_out", "event_src.vendor"]
DEFAULT_FILTER = '''searchProc("example_process") | filter(src.ip = '192.0.2.10') | select(time, text, src.ip, src.port, assigned_src_ip, assigned_src_port, dst.ip, dst.port, object, importance, duration, protocol, action, status, count.bytes_in, count.bytes_out, event_src.vendor) | sort(time desc)'''

SIGNATURE_KEYS = ('core_host','username','auth_mode','date_from','date_to','timezone','filter','fields','interval_minutes','page_size','mode','auto_split','cleanup_after_merge')

def config_signature(cfg):
    return hashlib.sha256(dump({k: cfg.get(k) for k in SIGNATURE_KEYS}).encode()).hexdigest()

def latest_run_dir(output_dir):
    history = Path(output_dir).expanduser() / 'history'
    if not history.is_dir():
        return None
    candidates = [p for p in history.iterdir() if p.is_dir() and (p / '.run_signature.json').exists()]
    return max(candidates, key=lambda p: (p / '.run_signature.json').stat().st_mtime) if candidates else None

def resolve_run_dir(output_dir, cfg, mode='resume'):
    """Return the per-export folder under history; resume only unfinished matching runs."""
    history = Path(output_dir).expanduser() / 'history'
    history.mkdir(parents=True, exist_ok=True)
    signature = config_signature(cfg)
    candidates = []
    for folder in history.iterdir():
        marker = folder / '.run_signature.json'
        if not folder.is_dir() or not marker.is_file():
            continue
        try:
            meta = json.loads(marker.read_text(encoding='utf-8'))
            if meta.get('signature') == signature:
                candidates.append((folder, meta))
        except Exception:
            continue
    candidates.sort(key=lambda item: (item[0] / '.run_signature.json').stat().st_mtime, reverse=True)
    if mode == 'latest':
        if candidates:
            return candidates[0][0]
        fallback = latest_run_dir(output_dir)
        if fallback is not None:
            return fallback
        return None
    if mode == 'resume':
        for folder, meta in candidates:
            if meta.get('state', 'in_progress') != 'completed':
                return folder
    stamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    sequence_numbers = []
    for existing in history.iterdir():
        if not existing.is_dir():
            continue
        match = re.match(r'^(\d{3,})_', existing.name)
        if match:
            sequence_numbers.append(int(match.group(1)))
    sequence = max(sequence_numbers, default=0) + 1
    while True:
        folder = history / f'{sequence:03d}_{stamp}'
        try:
            folder.mkdir(parents=True, exist_ok=False)
            break
        except FileExistsError:
            sequence += 1
    (folder / '.run_signature.json').write_text(
        json.dumps({'signature': signature, 'state': 'in_progress', 'created_at': datetime.now().isoformat(timespec='seconds')}, ensure_ascii=False, indent=2),
        encoding='utf-8'
    )
    return folder

def parse_dt(value, tz_name):
    tz = ZoneInfo(tz_name)
    for fmt in (
        "%d.%m.%Y %H:%M",
        "%d.%m.%Y %H:%M:%S",
        "%d:%m:%Y %H:%M",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
    ):
        try: return datetime.strptime(value.strip(), fmt).replace(tzinfo=tz)
        except ValueError: pass
    raise ValueError(f"Не распознана дата: {value}. Используй формат ДД.ММ.ГГГГ ЧЧ:ММ")

def format_dt_display(value):
    """Format stored date/time values for the desktop history table."""
    if value is None:
        return ''
    raw = str(value).strip()
    if not raw:
        return ''
    formats = (
        "%d:%m:%Y %H:%M",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%d.%m.%Y %H:%M:%S",
        "%d.%m.%Y %H:%M",
    )
    for fmt in formats:
        try:
            return datetime.strptime(raw, fmt).strftime("%d.%m.%Y %H:%M")
        except ValueError:
            pass
    try:
        parsed = datetime.fromisoformat(raw.replace('Z', '+00:00'))
        return parsed.strftime("%d.%m.%Y %H:%M")
    except ValueError:
        return raw

def inclusive_minute_end_exclusive(end_dt):
    """Convert a minute-precision inclusive UI end into a half-open API boundary."""
    return end_dt + timedelta(minutes=1)


def epoch(dt): return int(dt.timestamp())
def clean_host(host): return host.strip().replace("https://", "").replace("http://", "").rstrip("/").split("/")[0]
def dump(obj): return json.dumps(obj, ensure_ascii=False, default=str)

def get_field(record, dotted):
    for key in (dotted, dotted.replace('.', '/')):
        if key in record: return record[key]
    cur = record
    for part in dotted.split('.'):
        if not isinstance(cur, dict) or part not in cur: return None
        cur = cur[part]
    return cur

def extract_select_fields(pdql):
    """Extract simple field names from PDQL select(...), preserving their order."""
    import re
    match = re.search(r'\bselect\s*\((.*?)\)', pdql, flags=re.IGNORECASE | re.DOTALL)
    if not match:
        return []
    body = match.group(1)
    fields = [part.strip() for part in body.split(',') if part.strip()]
    # Keep only field-like tokens (dotted names); fail closed if expressions/aliases are used.
    if any(not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*', f) for f in fields):
        return []
    return list(dict.fromkeys(fields))

class Exporter:
    manifest_lock = threading.RLock()

    def __init__(self, cfg, emit, stop):
        self.c, self.emit, self.stop = cfg, emit, stop
        # All files belonging to an export live in one timestamped history folder.
        self.out = Path(cfg.get('_run_dir') or cfg['output_dir']).expanduser()
        self.parts = self.out / 'json_parts'
        self.csvdir = self.out  # final CSV/aggregation files are stored directly in the run folder
        if cfg.get('_run_dir'):
            self.parts.mkdir(parents=True, exist_ok=True)
        self.manifest_file = self.out / '.manifest.json'
        self.signature = config_signature(cfg)
        marker = self.out / '.run_signature.json'
        if cfg.get('_run_dir') and not marker.exists():
            marker.write_text(json.dumps({'signature': self.signature, 'state': 'in_progress', 'created_at': datetime.now().isoformat(timespec='seconds')}, ensure_ascii=False, indent=2), encoding='utf-8')
        self.manifest = self.load_manifest(); self._manifest_snapshot = copy.deepcopy(self.manifest.get('windows', {})); self.worker = None; self.api = None

    def load_manifest(self):
        try:
            m = json.loads(self.manifest_file.read_text(encoding='utf-8'))
            if m.get('signature') == self.signature: return m
            self.emit('[INFO] Параметры изменились: старые части сохранены, для новой выгрузки создано отдельное состояние.')
        except Exception: pass
        return {'signature':self.signature, 'windows':{}}

    def save_manifest(self):
        # Merge only this Exporter instance's changed windows. Worker snapshots can
        # otherwise overwrite a newer completed state written by another thread.
        with self.manifest_lock:
            latest = {'signature': self.signature, 'windows': {}}
            try:
                current = json.loads(self.manifest_file.read_text(encoding='utf-8'))
                if current.get('signature') == self.signature:
                    latest['windows'].update(current.get('windows', {}))
            except Exception:
                pass

            snapshot = getattr(self, '_manifest_snapshot', {})
            current_windows = self.manifest.get('windows', {})
            for key in snapshot:
                if key not in current_windows:
                    latest['windows'].pop(key, None)
            changed = {
                key: copy.deepcopy(value)
                for key, value in current_windows.items()
                if key not in snapshot or snapshot[key] != value
            }
            latest['windows'].update(changed)
            self.manifest = latest
            self._manifest_snapshot = copy.deepcopy(latest['windows'])

            tmp = self.manifest_file.with_name(f'manifest_{threading.get_ident()}.tmp')
            tmp.write_text(json.dumps(self.manifest, ensure_ascii=False, indent=2), encoding='utf-8')
            tmp.replace(self.manifest_file)
            marker = self.out / '.run_signature.json'
            try:
                os.utime(marker, None)
            except OSError:
                pass

    def connect(self):
        try:
            from mpsiemlib.common.Interfaces import AuthType
            from mpsiemlib.modules import Creds, MPSIEMWorker, Settings, EventsAPI
        except ImportError as e:
            raise RuntimeError('mpsiemlib не установлен. Запусти install_macos.command') from e
        if not self.c['username'].strip() or not self.c['password'] or not self.c['core_host'].strip():
            raise ValueError('Заполни hostname Core, логин и пароль.')
        creds = Creds()
        creds.core_hostname = clean_host(self.c['core_host'])
        creds.core_auth_type = AuthType.LOCAL if self.c['auth_mode'] == 'Local' else AuthType.LDAP
        creds.core_login = self.c['username'].strip(); creds.core_pass = self.c['password']
        settings = Settings(); settings.connection_timeout = int(self.c['timeout'])
        settings.events_batch_size = int(self.c['page_size'])
        self.worker = MPSIEMWorker(creds, settings)
        # В mpsiemlib 1.7.1 get_module() заранее строит реестр ВСЕХ модулей.
        # При этом _events_factory() импортирует Events, которому нужен
        # Elasticsearch. Нам нужен только EventsAPI через Core, поэтому
        # создаём его напрямую, не загружая неиспользуемый Events.
        auth = self.worker._MPSIEMWorker__auth
        self.api = EventsAPI(auth, settings)
        return self.api

    def close(self):
        sessions = getattr(getattr(self.api, 'auth', None), 'sessions', {})
        if isinstance(sessions, dict):
            for s in sessions.values():
                try: s.close()
                except Exception: pass

    def test_connection(self):
        api = self.connect()
        fields = api.get_events_metadata()
        self.emit(f'[OK] Core авторизовал пользователя. EventsAPI доступен. Полей метаданных: {len(fields)}.')
        try:
            taxonomy = api.get_events_taxonomy()
            self.emit(f'[OK] Каталог полей сохранён: {p}')
        except Exception as e: self.emit(f'[WARN] Каталог полей недоступен: {e}')

    def test_filter(self):
        api = self.api or self.connect()
        start = parse_dt(self.c['date_from'], self.c['timezone'])
        end_inclusive = parse_dt(self.c['date_to'], self.c['timezone'])
        if end_inclusive < start: raise ValueError('Конец периода не может быть раньше начала.')
        end_exclusive = inclusive_minute_end_exclusive(end_inclusive)
        if not hasattr(api, 'get_events_by_filter_v3_page'):
            raise RuntimeError('В установленном SDK нет get_events_by_filter_v3_page. Нужна mpsiemlib 1.7.1.')
        resp = api.get_events_by_filter_v3_page(self.c['filter'].strip(), epoch(start), epoch(min(end_exclusive,start+timedelta(minutes=5))), 0, 5, None)
        events = resp.get('events') or []
        self.emit(f'[TEST] API принял PDQL. За первые 5 минут получено событий: {len(events)}.')
        self.emit('[TEST] Проверка успешна: синтаксис запроса принят Core. Нулевой результат не означает ошибку, если за тестовый интервал нет событий.')
        if events and isinstance(events[0],dict): self.emit('[TEST] Поля первой записи: '+', '.join(list(events[0].keys())[:30]))

    def progress(self, event, **payload):
        cb=self.c.get('progress_callback')
        if cb:
            try: cb(event, payload)
            except Exception: pass

    def get_found_count(self, token, retrieved_count=0):
        """Return Core's exact total for a v3 query token, or None if unavailable."""
        if not token:
            return 0 if int(retrieved_count or 0) == 0 else None
        counter = getattr(self.api, 'get_events_count_by_token', None)
        if not callable(counter):
            self.emit('[WARN] В установленном SDK недоступен счётчик событий по токену; число найденных событий не определено.')
            return None
        try:
            return int(counter(token))
        except Exception as exc:
            self.emit(f'[WARN] Не удалось получить число найденных событий из Core: {self.describe_error(exc)}')
            return None

    def window_key(self, i, a, b): return f'{i:06d}_{a:%Y%m%d_%H%M%S}_{b:%Y%m%d_%H%M%S}'
    def page_path(self, key, page): return self.parts / f'{key}_page_{page:06d}.jsonl'

    def request_page(self, query, a, b, offset, limit, token):
        last = None
        for attempt in range(int(self.c['retries'])+1):
            if self.stop.is_set(): return None
            try: return self.api.get_events_by_filter_v3_page(query, a, b, offset, limit, token)
            except Exception as e:
                last = e
                status = getattr(getattr(e, 'response', None), 'status_code', None)
                if status is not None and 400 <= status < 500 and status != 429:
                    break  # Ошибка запроса/прав: повтор без изменения параметров не поможет.
                if attempt >= int(self.c['retries']): break
                delay = min(30, 2**attempt); self.emit(f'[WARN] Ошибка Core API: {type(e).__name__}. Повтор через {delay} сек.')
                for _ in range(delay*10):
                    if self.stop.is_set(): return None
                    time.sleep(.1)
        wrapped=RuntimeError(f'Core API: {type(last).__name__}: {last}')
        wrapped.response=getattr(last,'response',None)
        wrapped.status_code=getattr(getattr(last,'response',None),'status_code',None)
        raise wrapped

    def export_window(self, i, start, end):
        key = self.window_key(i,start,end); state = self.manifest['windows'].get(key,{})
        count=int(state.get('count',0)); token=state.get('token')
        found_count=state.get('found_count')
        if state.get('completed'):
            if found_count is None:
                found_count=self.get_found_count(token,count)
                if found_count is not None:
                    state['found_count']=found_count
                    self.manifest['windows'][key]=state
                    self.save_manifest()
            self.progress('existing_events', delta=count)
            if found_count is not None: self.progress('found', count=found_count)
            self.emit(f'[SKIP] Уже выгружено: {start} — {end}')
            return count

        self.progress('existing_events', delta=count)
        limit=int(self.c['page_size']); offset=int(state.get('offset',0)); page=int(state.get('page',1))
        found_count_checked = found_count is not None
        if not found_count_checked and token:
            found_count=self.get_found_count(token,count)
            found_count_checked=True
            if found_count is not None: self.progress('found', count=found_count)
        while not self.stop.is_set():
            resp=self.request_page(self.c['filter'].strip(),epoch(start),epoch(end),offset,limit,token)
            if resp is None: return count
            if not isinstance(resp,dict) or not isinstance(resp.get('events'),list): raise RuntimeError('Core API вернул неожиданный ответ: нет списка events.')
            events=resp['events']; token=resp.get('token') or token
            if not found_count_checked:
                found_count=self.get_found_count(token,count+len(events))
                found_count_checked=True
                if found_count is not None: self.progress('found', count=found_count)
            if events:
                target=self.page_path(key,page); tmp=target.with_suffix('.tmp')
                with tmp.open('w',encoding='utf-8') as f:
                    for ev in events: f.write(dump(ev)+'\n')
                tmp.replace(target); count+=len(events); page+=1; offset+=limit
                if count>int(self.c['max_per_window']): raise RuntimeError('Превышен лимит событий на временное окно. Уменьши длину окна.')
                state={'completed':False,'count':count,'offset':offset,'page':page,'token':token}
                if found_count is not None: state['found_count']=found_count
                self.manifest['windows'][key]=state; self.save_manifest()
                self.emit(f'[PAGE] Окно {i+1}: +{len(events)} событий; всего {count}.'); self.progress('events', delta=len(events))
            if len(events)<limit:
                if not found_count_checked:
                    found_count=self.get_found_count(token,count)
                    found_count_checked=True
                    if found_count is not None: self.progress('found', count=found_count)
                state={'completed':True,'count':count,'offset':offset,'page':page,'token':token,'found_count':found_count}
                self.manifest['windows'][key]=state; self.save_manifest()
                self.emit(f'[OK] {start} — {end-timedelta(minutes=1)} (конец включительно): {count} событий'); return count
            if float(self.c['pause_seconds'])>0: time.sleep(float(self.c['pause_seconds']))
        return count

    def export_aggregation(self, i, start, end):
        key=self.window_key(i,start,end); state=self.manifest['windows'].get(key,{})
        path=self.parts/f'{key}_aggregation.json'
        if state.get('completed') and path.exists(): return int(state.get('count',0))
        response=self.api.get_events_aggregation_v3(self.c['filter'].strip(),epoch(start),epoch(end),int(self.c['aggregation_limit']))
        path.write_text(json.dumps(response,ensure_ascii=False,indent=2,default=str),encoding='utf-8')
        count=len(response.get('rows') or []); self.manifest['windows'][key]={'completed':True,'count':count}; self.save_manifest()
        self.emit(f'[OK] Агрегация {start} — {end-timedelta(minutes=1)} (конец включительно): {count} строк'); return count

    def run(self):
        started=time.monotonic(); self.c['run_started_at']=datetime.now().isoformat(timespec='seconds')
        start=parse_dt(self.c['date_from'],self.c['timezone'])
        end_inclusive=parse_dt(self.c['date_to'],self.c['timezone'])
        if end_inclusive<start: raise ValueError('Конец периода не может быть раньше начала.')
        end=inclusive_minute_end_exclusive(end_inclusive)
        step=timedelta(minutes=int(self.c['interval_minutes']))
        windows=[]; cur=start; i=0
        while cur<end:
            nxt=min(cur+step,end); windows.append((i,cur,nxt)); cur=nxt; i+=1
        workers=min(4,max(1,int(self.c.get('workers',1))))
        workers=1 if self.c['mode']=='Агрегация' else min(workers,len(windows))
        self.last_threads=workers; total_rows=0; failures=[]
        self.progress('init',total=len(windows),events=0)
        self.emit(f'[PLAN] Период: {start} — {end_inclusive} (конец включительно; внутренняя граница API: {end}). Окон: {len(windows)}. Потоков: {workers}.')
        if workers==1:
            self.connect(); self.emit('[OK] Авторизация через Core выполнена. Elasticsearch/Storage не используется.')
            try:
                for i,a,b in windows:
                    if self.stop.is_set(): break
                    self.emit(f'[{i+1}/{len(windows)}] {a} — {b-timedelta(minutes=1)} (конец включительно)')
                    try:
                        if self.c['mode']=='Агрегация': total_rows+=self.export_aggregation(i,a,b)
                        else: total_rows+=self.process_window(i,a,b)
                    except Exception as exc:
                        failures.append((a,b,exc)); self.mark_failed(i,a,b,exc)
                        self.emit(f'[ERROR] {self.describe_error(exc)} | окно {a} — {b-timedelta(minutes=1)} (конец включительно)')
                    self.progress('window_done',count=0,skipped=False)
                    if not self.stop.is_set() and float(self.c['pause_seconds'])>0: time.sleep(float(self.c['pause_seconds']))
            finally: self.close()
        else:
            chunks=[windows[j::workers] for j in range(workers)]
            self.emit(f'[INFO] Параллельная выгрузка: {workers} поток(а), каждый со своей сессией Core API.')
            def run_chunk(chunk, worker_num):
                worker=Exporter(self.c,self.emit,self.stop); subtotal=0; local_errors=[]
                try:
                    worker.connect(); worker.emit(f'[WORKER {worker_num}] Авторизация готова; окон: {len(chunk)}')
                    for i,a,b in chunk:
                        if self.stop.is_set(): break
                        worker.emit(f'[{i+1}/{len(windows)}] {a} — {b-timedelta(minutes=1)} (конец включительно; поток {worker_num})')
                        try: subtotal+=worker.process_window(i,a,b)
                        except Exception as exc:
                            worker.mark_failed(i,a,b,exc); local_errors.append((a,b,exc))
                            worker.emit(f'[ERROR] {worker.describe_error(exc)} | окно {a} — {b-timedelta(minutes=1)} (конец включительно)')
                        worker.progress('window_done',count=0,skipped=False)
                        if not self.stop.is_set() and float(self.c['pause_seconds'])>0: time.sleep(float(self.c['pause_seconds']))
                    return subtotal,local_errors
                finally: worker.close()
            with ThreadPoolExecutor(max_workers=workers,thread_name_prefix='siem-export') as pool:
                futures=[pool.submit(run_chunk,chunk,n+1) for n,chunk in enumerate(chunks)]
                for future in futures:
                    try:
                        subtotal,errs=future.result(); total_rows+=subtotal; failures.extend(errs)
                    except Exception as e: failures.append((None,None,e)); self.emit(f'[ERROR] Поток завершился: {self.describe_error(e)}')
            self.manifest=self.load_manifest(); self._manifest_snapshot=copy.deepcopy(self.manifest.get('windows', {}))
        if self.stop.is_set(): self.emit('[STOP] Остановлено. Сохранённые страницы и manifest оставлены для продолжения.')
        elif failures:
            self.emit(f'[WARN] {len(failures)} проблемных окна. Итоговое объединение не выполнено; используй «Повторить неудачные окна».')
        else:
            if self.c['mode']=='События': written_rows=self.merge_csv()
            else: written_rows=self.merge_aggregation_csv()
            statistics=self.collect_export_statistics(written_rows)
            self.save_run_history(written_rows,time.monotonic()-started,statistics)
            if self.c.get('cleanup_after_merge'):
                self.cleanup_intermediate()
            if self.c['mode']=='События':
                self.emit(f'[STATS] Найдено в Core: {self.format_stat(statistics["found_events"])}')
                self.emit(f'[STATS] Получено приложением: {self.format_stat(statistics["retrieved_events"])}')
                self.emit(f'[STATS] Записано в итоговый файл: {self.format_stat(statistics["written_events"])}')
                if statistics.get('deduplicated_events') is not None:
                    self.emit(f'[STATS] Удалено дубликатов: {self.format_stat(statistics["deduplicated_events"])}')
            else:
                self.emit(f'[STATS] Строк агрегации записано: {written_rows}')
        elapsed=time.monotonic()-started
        result_rows=written_rows if not self.stop.is_set() and not failures else total_rows
        self.emit(f'[STATS] Всего событий/строк в результате: {result_rows} | Время операции: {elapsed:.1f} сек')
        self.emit(f'[DONE] Строк в текущем запуске: {result_rows}')

    def describe_error(self, exc):
        response=getattr(exc,'response',None); status=getattr(exc,'status_code',None) or getattr(response,'status_code',None)
        if status==401: return 'Ошибка авторизации (HTTP 401): проверь логин/пароль'
        if status==403: return 'Недостаточно прав (HTTP 403)'
        if status==400: return 'Core отклонил запрос (HTTP 400): проверь синтаксис PDQL, поля и временные параметры'
        if status==404: return 'API-метод не найден (HTTP 404): проверь версию Core/SDK'
        if status==429: return 'Core ограничивает частоту запросов (HTTP 429): уменьши потоки или добавь паузу'
        if status and status>=500: return f'Ошибка Core API (HTTP {status}): серверная ошибка'
        if isinstance(exc,TimeoutError) or 'timeout' in type(exc).__name__.lower(): return 'Таймаут соединения: увеличь таймаут или уменьши размер окна'
        return f'{type(exc).__name__}: {exc}'

    def mark_failed(self, i, start, end, error):
        key=self.window_key(i,start,end)
        state=self.manifest.get('windows',{}).get(key,{})
        self.manifest['windows'][key]={'completed':False,'failed':True,'error':str(error),'count':int(state.get('count',0)),'failed_at':datetime.now().isoformat(timespec='seconds')}
        self.save_manifest()

    def process_window(self, i, start, end, min_minutes=5):
        try: return self.export_window(i,start,end)
        except Exception as exc:
            span=(end-start).total_seconds()/60
            # Only split recoverable/volume-related failures; do not split clear PDQL/auth errors.
            status=getattr(exc,'status_code',None) or getattr(getattr(exc,'response',None),'status_code',None)
            permanent=status is not None and 400<=status<500 and status != 408
            if not self.c.get('auto_split') or span<=min_minutes or permanent:
                raise
            midpoint=start+timedelta(minutes=max(min_minutes,int(span//2)))
            if midpoint>=end or midpoint<=start: raise
            self.emit(f'[AUTO-SPLIT] Ошибка окна {start} — {end-timedelta(minutes=1)} (конец включительно); разбиваю на два меньших интервала.')
            child_total=0; child_failed=False
            for child_i,a,b in [(i*1000+1,start,midpoint),(i*1000+2,midpoint,end)]:
                try: child_total+=self.process_window(child_i,a,b,min_minutes)
                except Exception as child_exc:
                    child_failed=True; self.mark_failed(child_i,a,b,child_exc)
            key=self.window_key(i,start,end)
            self.manifest['windows'][key]={'completed':not child_failed,'split_parent':True,'failed':child_failed,'count':child_total,'split_into':[self.window_key(ci,a,b) for ci,a,b in [(i*1000+1,start,midpoint),(i*1000+2,midpoint,end)]]}
            self.save_manifest()
            if child_failed: raise RuntimeError(f'Часть дочерних интервалов не завершилась: {start} — {end}')
            return child_total

    def retry_failed_windows(self):
        retry_started=time.monotonic(); self.last_threads=1
        start=parse_dt(self.c['date_from'],self.c['timezone'])
        end_inclusive=parse_dt(self.c['date_to'],self.c['timezone'])
        if end_inclusive<start: raise ValueError('Конец периода не может быть раньше начала.')
        end=inclusive_minute_end_exclusive(end_inclusive)
        step=timedelta(minutes=int(self.c['interval_minutes'])); base=[]; cur=start; idx=0
        while cur<end:
            nxt=min(cur+step,end); base.append((idx,cur,nxt)); cur=nxt; idx+=1
        states=self.manifest.get('windows',{}); failed=[]
        # Retry failed leaf windows from manifest, including children created by AUTO-SPLIT.
        import re
        key_pattern=re.compile(r'^(\d+)_((?:\d{8}_\d{6}))_((?:\d{8}_\d{6}))$')
        tz=ZoneInfo(self.c['timezone'])
        for key, st in states.items():
            if st.get('split_parent'):
                continue
            if not (st.get('failed') or (not st.get('completed') and int(st.get('count',0) or 0)>0)):
                continue
            match=key_pattern.match(key)
            if not match:
                continue
            i=int(match.group(1))
            a=datetime.strptime(match.group(2),'%Y%m%d_%H%M%S').replace(tzinfo=tz)
            b=datetime.strptime(match.group(3),'%Y%m%d_%H%M%S').replace(tzinfo=tz)
            failed.append((i,a,b))
        failed.sort(key=lambda item:item[1])
        if not failed: self.emit('[INFO] Не найдено проблемных окон.'); return
        self.emit(f'[RETRY] Повтор проблемных окон: {len(failed)}')
        self.progress('init',total=len(failed),events=0)
        retry_events=0
        self.connect()
        try:
            for i,a,b in failed:
                if self.stop.is_set(): break
                try:
                    selfprocess=self.export_aggregation(i,a,b) if self.c['mode']=='Агрегация' else self.process_window(i,a,b)
                    retry_events+=selfprocess; self.emit(f'[RETRY OK] {a} — {b-timedelta(minutes=1)} (конец включительно): {selfprocess} записей/событий')
                except Exception as exc: self.mark_failed(i,a,b,exc); self.emit(f'[RETRY ERROR] {self.describe_error(exc)}')
                self.progress('window_done',count=0,skipped=False)
        finally: self.close()
        self.manifest=self.load_manifest(); self._manifest_snapshot=copy.deepcopy(self.manifest.get('windows', {}))
        remaining=[v for v in self.manifest.get('windows',{}).values() if v.get('failed') and not v.get('split_parent')]
        if not self.stop.is_set() and not remaining:
            if self.c['mode']=='События': written_rows=self.merge_csv()
            else: written_rows=self.merge_aggregation_csv()
            self.manifest=self.load_manifest(); self._manifest_snapshot=copy.deepcopy(self.manifest.get('windows', {}))
            statistics=self.collect_export_statistics(written_rows)
            self.save_run_history(written_rows,time.monotonic()-retry_started,statistics)
            if self.c.get('cleanup_after_merge'): self.cleanup_intermediate()
            if self.c['mode']=='События':
                self.emit(f'[STATS] Найдено в Core: {self.format_stat(statistics["found_events"])}')
                self.emit(f'[STATS] Получено приложением: {self.format_stat(statistics["retrieved_events"])}')
                self.emit(f'[STATS] Записано в итоговый файл: {self.format_stat(statistics["written_events"])}')
            self.emit('[RETRY] Проблемные интервалы обработаны; итоговые файлы обновлены.')
        else: self.emit(f'[RETRY] Осталось проблемных интервалов: {len(remaining)}. Итоговые файлы не обновлялись.')

    @staticmethod
    def format_stat(value):
        if value is None:
            return 'не определено'
        return f'{int(value):,}'.replace(',', ' ')

    def collect_export_statistics(self, written_count):
        written_count=int(written_count or 0)
        if self.c.get('mode') != 'События':
            return {
                'found_events': None,
                'retrieved_events': None,
                'written_events': written_count,
                'deduplicated_events': None,
                'note': 'Для режима агрегации сравнение количества отдельных событий не применяется.'
            }
        leaf_states=[
            state for state in self.manifest.get('windows',{}).values()
            if state.get('completed') and not state.get('split_parent')
        ]
        retrieved=sum(int(state.get('count',0) or 0) for state in leaf_states)
        found_values=[state.get('found_count') for state in leaf_states]
        found=sum(int(value) for value in found_values) if all(value is not None for value in found_values) else None
        return {
            'found_events': found,
            'retrieved_events': retrieved,
            'written_events': written_count,
            'deduplicated_events': max(0,retrieved-written_count) if found is not None or retrieved >= written_count else None
        }

    def save_run_history(self, total_rows, elapsed_seconds, statistics=None):
        # Results are already in this history run folder; do not copy them elsewhere.
        saved = [name for name in ('events.csv', 'events_all.jsonl', 'aggregation.csv') if (self.out / name).exists()]
        (self.out / 'query.pdql').write_text(self.c.get('filter', ''), encoding='utf-8')
        safe = {k: v for k, v in self.c.items() if k not in ('username', 'password', 'progress_callback', '_run_dir')}
        safe.pop('run_started_at', None)
        (self.out / 'export_settings.json').write_text(json.dumps(safe, ensure_ascii=False, indent=2, default=str), encoding='utf-8')
        statistics=statistics or self.collect_export_statistics(total_rows)
        rows_in_result=int(statistics.get('written_events') if statistics.get('written_events') is not None else total_rows)
        report = {
            'started_at': self.c.get('run_started_at'),
            'finished_at': datetime.now().isoformat(timespec='seconds'),
            'elapsed_seconds': round(elapsed_seconds, 2),
            'rows_in_result': rows_in_result,
            'mode': self.c.get('mode'),
            'threads': int(getattr(self,'last_threads',1 if self.c.get('mode') == 'Агрегация' else min(4,max(1,int(self.c.get('workers',1)))))),
            'interval_minutes': int(self.c.get('interval_minutes', 0)),
            'date_from': self.c.get('date_from'),
            'date_to': self.c.get('date_to'),
            'timezone': self.c.get('timezone'),
            'files': saved,
            'query': 'query.pdql',
            'settings': 'export_settings.json',
            'statistics': statistics
        }
        (self.out / 'export_report.json').write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
        if self.c.get('mode') == 'События':
            comparison = (
                f"Найдено в Core: {self.format_stat(statistics.get('found_events'))}\n"
                f"Получено приложением: {self.format_stat(statistics.get('retrieved_events'))}\n"
                f"Записано в итоговый файл: {self.format_stat(statistics.get('written_events'))}\n"
                f"Удалено дубликатов: {self.format_stat(statistics.get('deduplicated_events'))}\n"
            )
        else:
            comparison = f"Строк агрегации записано: {self.format_stat(statistics.get('written_events'))}\n"
        (self.out / 'export_report.txt').write_text(
            f"Выгрузка завершена\n{comparison}"
            f"Время операции: {elapsed_seconds:.1f} сек\n"
            f"Потоков: {report['threads']}\nПериод: {report['date_from']} — {report['date_to']}\n"
            f"Файлы: {', '.join(saved)}\nПапка истории: {self.out}\n",
            encoding='utf-8'
        )
        marker = self.out / '.run_signature.json'
        try:
            meta = json.loads(marker.read_text(encoding='utf-8'))
        except Exception:
            meta = {'signature': self.signature}
        meta.update({'signature': self.signature, 'state': 'completed', 'finished_at': report['finished_at']})
        marker.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding='utf-8')
        self.emit(f'[HISTORY] Результаты и отчёт сохранены в единственной папке выгрузки: {self.out}')

    def iter_records(self):
        # Merge only fully completed windows; interrupted windows remain available for resume.
        completed = [key for key, state in self.manifest.get('windows', {}).items() if state.get('completed') and not state.get('split_parent')]
        paths = []
        for key in completed:
            paths.extend(self.parts.glob(f'{key}_page_*.jsonl'))
        for p in sorted(paths):
            with p.open(encoding='utf-8') as f:
                for line in f:
                    try:
                        obj=json.loads(line)
                        if isinstance(obj,dict) and isinstance(obj.get('_source'),dict): obj=obj['_source']
                        if isinstance(obj,dict): yield obj
                    except json.JSONDecodeError: self.emit(f'[WARN] Повреждённая строка: {p.name}')

    def clear_temp_jsonl(self):
        # Only intermediate page files and their incomplete temporary writes are removed.
        targets=list(self.parts.glob('*_page_*.jsonl'))+list(self.parts.glob('*_page_*.tmp'))
        removed=0; bytes_removed=0; affected=set()
        for path in targets:
            try:
                # Extract the window key from the page filename, preserving manifest bookkeeping.
                name=path.name
                key=name.split('_page_',1)[0]
                affected.add(key)
                bytes_removed+=path.stat().st_size if path.exists() else 0
                path.unlink(); removed+=1
            except FileNotFoundError: pass
        with self.manifest_lock:
            # Once intermediate page files are cleared, saved offsets and completion states
            # are invalid for resume. Replace (do not merge) the manifest with an empty state.
            self.manifest={'signature':self.signature,'windows':{}}; self._manifest_snapshot={}
            tmp=self.manifest_file.with_name('manifest_cleanup.tmp')
            tmp.write_text(json.dumps(self.manifest,ensure_ascii=False,indent=2),encoding='utf-8')
            tmp.replace(self.manifest_file)
        self.emit(f'[CLEAN] Удалено временных файлов JSONL: {removed} ({bytes_removed/1024/1024:.2f} МБ). Итоговые CSV/JSONL не затронуты.')
        return removed


    def cleanup_intermediate(self):
        # Called only after final output and history snapshots have been created.
        removed=self.clear_temp_jsonl()
        aggregation_files=list(self.parts.glob('*_aggregation.json'))
        aggregation_bytes=0
        for path in aggregation_files:
            try:
                aggregation_bytes+=path.stat().st_size; path.unlink(); removed+=1
            except FileNotFoundError: pass
        if aggregation_files:
            self.emit(f'[CLEAN] Удалено промежуточных файлов агрегации: {len(aggregation_files)} ({aggregation_bytes/1024/1024:.2f} МБ).')
        return removed


    def merge_aggregation_csv(self):
        rows_out=[]
        for p in sorted(self.parts.glob('*_aggregation.json')):
            try:
                data=json.loads(p.read_text(encoding='utf-8'))
                # Window boundaries are embedded in the filename; keep original groups/values intact.
                for row in data.get('rows') or []:
                    rows_out.append({'source_file':p.name,'groups':dump(row.get('groups',[])),'values':dump(row.get('values',[])),'columns':dump(data.get('columns',[]))})
            except Exception as e: self.emit(f'[WARN] Не прочитан {p.name}: {e}')
        path=self.out/'aggregation.csv'
        with path.open('w',encoding='utf-8-sig',newline='') as f:
            w=csv.DictWriter(f,fieldnames=['source_file','groups','values','columns']); w.writeheader(); w.writerows(rows_out)
        self.emit(f'[CSV] Агрегация: {path}, строк: {len(rows_out)}')
        return len(rows_out)

    def merge_csv(self):
        fields=self.c['fields']
        if not fields: raise ValueError('Укажи поля CSV.')

        # Проверяем, что есть завершённые окна и сохранённые страницы. Не создаём
        # пустые итоговые файлы, если manifest/части не найдены.
        completed=[key for key,state in self.manifest.get('windows',{}).items() if state.get('completed') and not state.get('split_parent')]
        page_paths=[]
        for key in completed:
            page_paths.extend(self.parts.glob(f'{key}_page_*.jsonl'))
        page_paths=sorted(page_paths)
        if not page_paths:
            raise RuntimeError('Не найдены сохранённые страницы событий для объединения. Итоговые файлы не изменены.')

        csv_path=self.out/'events.csv'
        json_path=self.out/'events_all.jsonl'
        csv_tmp=csv_path.with_suffix('.csv.tmp')
        json_tmp=json_path.with_suffix('.jsonl.tmp')
        seen=set() if self.c['deduplicate'] else None
        count=0
        try:
            with csv_tmp.open('w',encoding='utf-8-sig',newline='') as cf, json_tmp.open('w',encoding='utf-8') as jf:
                writer=csv.DictWriter(cf,fieldnames=fields)
                writer.writeheader()
                # Потоковая обработка: не держим все 22 000+ записей в памяти.
                for r in self.iter_records():
                    if seen is not None:
                        sig=hashlib.sha256(dump({f:get_field(r,f) for f in fields}).encode()).hexdigest()
                        if sig in seen: continue
                        seen.add(sig)
                    writer.writerow({field:get_field(r,field) for field in fields})
                    jf.write(dump(r)+'\n')
                    count+=1
            if count==0:
                raise RuntimeError('В сохранённых страницах не найдено ни одной записи. Итоговые файлы не заменены.')
            # Заменяем итоговые файлы только после успешного завершения обоих потоков.
            csv_tmp.replace(csv_path)
            json_tmp.replace(json_path)
        except Exception:
            for tmp in (csv_tmp,json_tmp):
                try: tmp.unlink()
                except FileNotFoundError: pass
            raise
        self.emit(f'[CSV] {csv_path}: {count} строк. Полные записи: {json_path}')
        return count

