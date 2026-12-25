#!/usr/bin/env python3
"""MP SIEM Exporter — cross-platform PySide6 desktop interface."""
from __future__ import annotations
import json, os, platform, re, subprocess, sys, threading, time, traceback
from datetime import datetime
from pathlib import Path
from PySide6.QtCore import Qt, QThread, Signal, QDateTime, QUrl
from PySide6.QtGui import QSyntaxHighlighter, QTextCharFormat, QColor, QFont, QPalette, QDesktopServices
from PySide6.QtWidgets import (QApplication,QMainWindow,QWidget,QVBoxLayout,QHBoxLayout,QFormLayout,QGridLayout,QGroupBox,QLabel,QLineEdit,QComboBox,QSpinBox,QDoubleSpinBox,QCheckBox,QPushButton,QTabWidget,QPlainTextEdit,QProgressBar,QTableWidget,QTableWidgetItem,QHeaderView,QFileDialog,QMessageBox,QAbstractItemView,QScrollArea,QSizePolicy,QDateTimeEdit,QCalendarWidget,QDialog,QListWidget,QInputDialog)
from exporter_core import Exporter, DEFAULT_FILTER, DEFAULT_OUTPUT_DIR, parse_dt, format_dt_display, extract_select_fields, resolve_run_dir, latest_run_dir

DATE_DISPLAY_FORMAT = 'dd.MM.yyyy HH:mm'
FILTERS_FILE = Path.home() / '.mp_siem_exporter_pdql_filters.json'

class PDQLHighlighter(QSyntaxHighlighter):
    def __init__(self, doc):
        super().__init__(doc); self.rules=[]
        def add(pattern,color,bold=False):
            fmt=QTextCharFormat(); fmt.setForeground(QColor(color))
            if bold: fmt.setFontWeight(QFont.Weight.Bold)
            self.rules.append((re.compile(pattern,re.IGNORECASE),fmt))
        add(r'\b(searchProc|filter|select|sort|groupby|having|limit|offset|count|sum|avg|min|max)\b','#C4A7FF',True)
        add(r'\b(AND|OR|NOT|IN|LIKE|IS|NULL|ASC|DESC|AS)\b','#F6C177',True)
        add(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"",'#A6E3A1')
        add(r'\b\d+(?:\.\d+)?\b','#89DCEB')
    def highlightBlock(self,text):
        for pattern,fmt in self.rules:
            for m in pattern.finditer(text): self.setFormat(m.start(),m.end()-m.start(),fmt)


class SavedFiltersDialog(QDialog):
    def __init__(self, current_query, parent=None):
        super().__init__(parent)
        self.setWindowTitle('Сохранённые PDQL-фильтры')
        self.setMinimumSize(780, 500)
        self.current_query = current_query.strip()
        self.selected_filter = None
        self.filters = self.read_filters()

        root = QVBoxLayout(self)
        root.setContentsMargins(14, 14, 14, 14)
        root.setSpacing(10)
        body = QHBoxLayout()
        body.setSpacing(12)

        left = QVBoxLayout()
        left.addWidget(QLabel('Список фильтров'))
        self.filter_list = QListWidget()
        self.filter_list.currentRowChanged.connect(self.show_selected)
        self.filter_list.itemDoubleClicked.connect(lambda _item: self.use_selected())
        left.addWidget(self.filter_list, 1)
        body.addLayout(left, 1)

        right = QVBoxLayout()
        right.addWidget(QLabel('Текст выбранного фильтра'))
        self.preview = QPlainTextEdit()
        self.preview.setReadOnly(True)
        self.preview.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
        self.preview.setFont(QFont('Menlo' if sys.platform == 'darwin' else 'Consolas', 10))
        right.addWidget(self.preview, 1)
        body.addLayout(right, 2)
        root.addLayout(body, 1)

        actions = QHBoxLayout()
        actions.addWidget(self.make_button('Сохранить текущий', self.save_current))
        actions.addWidget(self.make_button('Переименовать', self.rename_selected))
        actions.addWidget(self.make_button('Удалить', self.delete_selected, 'danger'))
        actions.addStretch(1)
        actions.addWidget(self.make_button('Загрузить выбранный', self.use_selected, 'primary'))
        actions.addWidget(self.make_button('Закрыть', self.reject))
        root.addLayout(actions)
        self.reload_list()

    def make_button(self, title, action, kind=''):
        button = QPushButton(title)
        button.clicked.connect(action)
        if kind:
            button.setObjectName(kind)
        return button

    def read_filters(self):
        try:
            raw = json.loads(FILTERS_FILE.read_text(encoding='utf-8'))
        except FileNotFoundError:
            return []
        except Exception as exc:
            QMessageBox.warning(self, 'Сохранённые фильтры', f'Не удалось прочитать файл фильтров:\n{exc}')
            return []
        entries = raw.get('filters', []) if isinstance(raw, dict) else raw
        if isinstance(entries, dict):
            entries = [{'name': name, 'query': query} for name, query in entries.items()]
        result = []
        for item in entries if isinstance(entries, list) else []:
            if isinstance(item, dict) and str(item.get('name', '')).strip() and isinstance(item.get('query'), str):
                result.append({'name': str(item['name']).strip(), 'query': item['query']})
        return sorted(result, key=lambda item: item['name'].casefold())

    def write_filters(self):
        FILTERS_FILE.parent.mkdir(parents=True, exist_ok=True)
        temporary = FILTERS_FILE.with_suffix('.tmp')
        temporary.write_text(json.dumps({'filters': self.filters}, ensure_ascii=False, indent=2), encoding='utf-8')
        temporary.replace(FILTERS_FILE)
        if os.name != 'nt':
            try:
                FILTERS_FILE.chmod(0o600)
            except OSError:
                pass

    def reload_list(self, selected_name=None):
        self.filter_list.clear()
        for item in self.filters:
            self.filter_list.addItem(item['name'])
        if selected_name:
            matches = self.filter_list.findItems(selected_name, Qt.MatchFlag.MatchExactly)
            if matches:
                self.filter_list.setCurrentItem(matches[0])
        elif self.filters:
            self.filter_list.setCurrentRow(0)
        else:
            self.preview.clear()

    def selected_index(self):
        return self.filter_list.currentRow()

    def show_selected(self, index):
        if 0 <= index < len(self.filters):
            self.preview.setPlainText(self.filters[index]['query'])
        else:
            self.preview.clear()

    def save_current(self):
        if not self.current_query:
            QMessageBox.warning(self, 'Сохранение фильтра', 'Текущий PDQL-запрос пуст.')
            return
        name, ok = QInputDialog.getText(self, 'Сохранить фильтр', 'Название фильтра:')
        name = name.strip()
        if not ok or not name:
            return
        existing = next((item for item in self.filters if item['name'].casefold() == name.casefold()), None)
        if existing and QMessageBox.question(self, 'Обновить фильтр', f'Фильтр «{existing["name"]}» уже существует. Заменить его текущим запросом?') != QMessageBox.StandardButton.Yes:
            return
        if existing:
            existing['query'] = self.current_query
        else:
            self.filters.append({'name': name, 'query': self.current_query})
        self.filters.sort(key=lambda item: item['name'].casefold())
        try:
            self.write_filters()
        except Exception as exc:
            QMessageBox.critical(self, 'Сохранение фильтра', str(exc))
            return
        self.reload_list(name)

    def rename_selected(self):
        index = self.selected_index()
        if not 0 <= index < len(self.filters):
            return
        old_name = self.filters[index]['name']
        name, ok = QInputDialog.getText(self, 'Переименовать фильтр', 'Новое название:', text=old_name)
        name = name.strip()
        if not ok or not name or name == old_name:
            return
        if any(item['name'].casefold() == name.casefold() for i, item in enumerate(self.filters) if i != index):
            QMessageBox.warning(self, 'Переименование', 'Фильтр с таким названием уже существует.')
            return
        self.filters[index]['name'] = name
        self.filters.sort(key=lambda item: item['name'].casefold())
        try:
            self.write_filters()
        except Exception as exc:
            QMessageBox.critical(self, 'Переименование', str(exc))
            return
        self.reload_list(name)

    def delete_selected(self):
        index = self.selected_index()
        if not 0 <= index < len(self.filters):
            return
        name = self.filters[index]['name']
        if QMessageBox.question(self, 'Удалить фильтр', f'Удалить фильтр «{name}»?') != QMessageBox.StandardButton.Yes:
            return
        del self.filters[index]
        try:
            self.write_filters()
        except Exception as exc:
            QMessageBox.critical(self, 'Удаление фильтра', str(exc))
            return
        self.reload_list()

    def use_selected(self):
        index = self.selected_index()
        if not 0 <= index < len(self.filters):
            QMessageBox.information(self, 'Загрузка фильтра', 'Сначала выбери фильтр из списка.')
            return
        self.selected_filter = self.filters[index]['query']
        self.accept()

class ExportWorker(QThread):
    log=Signal(str); progress=Signal(str,dict); result=Signal(bool)
    def __init__(self,cfg,operation,stop_event): super().__init__(); self.cfg=cfg; self.operation=operation; self.stop_event=stop_event
    def run(self):
        ok=False
        def emit(s): self.log.emit(str(s))
        try:
            cfg=dict(self.cfg); cfg['progress_callback']=lambda e,p:self.progress.emit(e,p)
            ex=Exporter(cfg,emit,self.stop_event)
            try: self.operation(ex); ok=True
            finally: ex.close()
        except Exception as exc:
            response=getattr(exc,'response',None); details=''
            if response is not None:
                try: details='\n[HTTP RESPONSE] '+response.text[:6000]
                except Exception: pass
            log_root=Path(self.cfg.get('_run_dir') or self.cfg['output_dir']).expanduser()
            logdir=log_root/'logs'; logdir.mkdir(parents=True,exist_ok=True)
            path=logdir/('error_'+datetime.now().strftime('%Y%m%d_%H%M%S')+'.log')
            path.write_text(f'{type(exc).__name__}: {exc}{details}\n\n{traceback.format_exc()}',encoding='utf-8')
            emit(f'[ERROR] {type(exc).__name__}: {exc}\nПодробный журнал: {path}')
        self.result.emit(ok)

class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle('MP SIEM Exporter')
        self.setMinimumSize(860, 600)
        screen = QApplication.primaryScreen()
        if screen:
            area = screen.availableGeometry()
            width = min(1280, max(900, int(area.width() * 0.88)))
            height = min(860, max(620, int(area.height() * 0.90)))
            width = min(width, area.width()); height = min(height, area.height())
            self.resize(width, height)
            self.move(area.x() + (area.width()-width)//2, area.y() + (area.height()-height)//2)
        else:
            self.resize(1200, 780)
        self.worker=None; self.stop_event=threading.Event(); self.lines=[]; self.started=None; self.event_count=0; self.reused_event_count=0; self.found_estimate_sum=0; self.found_estimate_windows=0; self.progress_started=None; self.total=0; self.done=0; self.current_run_dir=None; self.current_started_at=None; self.sleep_guard=None; self._privacy_cleared=False
        self.setStyleSheet("""
        * { font-family: "SF Pro Text", "Segoe UI", sans-serif; font-size: 12px; }
        QMainWindow, QWidget { background: #1B263B; color: #E5E7EB; }
        QToolTip { background: #25344A; color: #F3F4F6; border: 1px solid #465A73; padding: 5px 8px; }
        QTabWidget::pane { background: #202D42; border: 1px solid #3A4B61; border-radius: 8px; top: -1px; }
        QTabBar { background: transparent; }
        QTabBar::tab { background: #26364D; color: #AEBBD0; padding: 8px 14px; margin-right: 3px; border: 1px solid #3A4B61; border-bottom: 0; border-top-left-radius: 7px; border-top-right-radius: 7px; }
        QTabBar::tab:selected { background: #354966; color: #E6EEF8; border-color: #465A73; }
        QTabBar::tab:hover:!selected { background: #30415A; color: #E5E7EB; }
        QGroupBox { background: #26364D; border: 1px solid #3A4B61; border-radius: 8px; margin-top: 10px; padding: 10px 11px 9px 11px; font-weight: 600; }
        QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 5px; color: #C5D0DF; }
        QLabel { color: #C5D0DF; background: transparent; border: 0; selection-background-color: transparent; selection-color: #C5D0DF; }
        QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox, QPlainTextEdit, QDateTimeEdit {
            background: #141E2E; color: #E7EDF5; border: 1px solid #3A4B61; border-radius: 5px; padding: 5px 7px;
            selection-background-color: #42658A; selection-color: #FFFFFF;
        }
        QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QDoubleSpinBox:focus, QPlainTextEdit:focus, QDateTimeEdit:focus { border: 1px solid #7899BF; }
        QComboBox::drop-down { border: 0; width: 22px; }
        QComboBox QAbstractItemView { background: #202D42; color: #E7EDF5; selection-background-color: #42658A; border: 1px solid #3A4B61; }
        QDateTimeEdit::drop-down { subcontrol-origin: padding; subcontrol-position: top right; width: 23px; border-left: 1px solid #3A4B61; background: #26364D; border-top-right-radius: 4px; border-bottom-right-radius: 4px; }
        QDateTimeEdit::drop-down:hover { background: #354966; }
        QCalendarWidget { background-color: #202D42; color: #E7EDF5; border: 1px solid #465A73; }
        QCalendarWidget QWidget { background-color: #202D42; color: #E7EDF5; }
        QCalendarWidget QWidget#qt_calendar_navigationbar { background-color: #26364D; border: 0; }
        QCalendarWidget QToolButton { background-color: #26364D; color: #E7EDF5; border: 1px solid #3A4B61; border-radius: 4px; padding: 4px 7px; font-weight: 600; }
        QCalendarWidget QToolButton:hover { background-color: #354966; border-color: #607995; }
        QCalendarWidget QToolButton:pressed { background-color: #202D42; }
        QCalendarWidget QToolButton::menu-indicator { image: none; }
        QCalendarWidget QSpinBox { background-color: #141E2E; color: #E7EDF5; border: 1px solid #3A4B61; border-radius: 4px; padding: 3px 5px; }
        QCalendarWidget QAbstractItemView { background-color: #182438; alternate-background-color: #202D42; color: #E7EDF5; selection-background-color: #42658A; selection-color: #FFFFFF; outline: 0; border: 1px solid #3A4B61; }
        QCalendarWidget QAbstractItemView:enabled { color: #E7EDF5; }
        QCalendarWidget QAbstractItemView:disabled { color: #68778C; }
        QCalendarWidget QHeaderView::section { background-color: #26364D; color: #AEBBD0; border: 0; padding: 5px 2px; font-weight: 600; }
        QCheckBox { spacing: 6px; color: #C5D0DF; }
        QCheckBox::indicator { width: 15px; height: 15px; }
        QPushButton { background: #30415A; color: #E0E8F2; border: 1px solid #465A73; border-radius: 5px; padding: 7px 11px; font-weight: 550; }
        QPushButton:hover { background: #3C506C; border-color: #607995; }
        QPushButton:pressed { background: #202D42; }
        QPushButton:disabled { background: #202D42; color: #8190A6; border-color: #3A4B61; }
        QPushButton#primary { background: #42658A; color: #FFFFFF; border: 1px solid #7899BF; }
        QPushButton#primary:hover { background: #52779E; }
        QPushButton#danger { background: #70434C; color: #FFFFFF; border: 1px solid #91616A; }
        QPushButton#danger:hover { background: #82515B; }
        QProgressBar { background: #141E2E; color: #E0E8F2; border: 1px solid #3A4B61; border-radius: 5px; height: 12px; text-align: center; }
        QProgressBar::chunk { background: #7899BF; border-radius: 4px; }
        QTableWidget { background: #182438; alternate-background-color: #202D42; color: #E0E8F2; border: 1px solid #3A4B61; border-radius: 6px; gridline-color: #34465E; selection-background-color: #42658A; selection-color: #FFFFFF; }
        QHeaderView::section { background: #26364D; color: #C5D0DF; padding: 7px; border: 0; border-right: 1px solid #3A4B61; font-weight: 600; }
        QScrollArea { border: 0; background: transparent; }
        QScrollBar:vertical { background: #182438; width: 9px; margin: 1px; }
        QScrollBar::handle:vertical { background: #465A73; min-height: 24px; border-radius: 4px; }
        QScrollBar::handle:vertical:hover { background: #607995; }
        QScrollBar:horizontal { background: #182438; height: 9px; margin: 1px; }
        QScrollBar::handle:horizontal { background: #465A73; min-width: 24px; border-radius: 4px; }
        """)
        central=QWidget(); self.setCentralWidget(central); root=QVBoxLayout(central); root.setContentsMargins(12,10,12,10); root.setSpacing(7)
        head=QHBoxLayout(); title=QLabel('MP SIEM Exporter'); title.setStyleSheet('font-size:19px;font-weight:700;color:#F2F6FC;')
        head.addWidget(title); head.addStretch(); self.status=QLabel('● Готово к работе'); self.set_status('● Готово к работе', '#91A2BA'); head.addWidget(self.status); root.addLayout(head)
        self.tabs=QTabWidget(); root.addWidget(self.tabs,1)
        self.build_overview(); self.build_pdql(); self.build_history(); self.build_logs(); self.build_problems(); self.load_local(); self.refresh_history(); self.refresh_problems()
        self.log('[INFO] Готово. Подключение выполняется к MP SIEM Core через mpsiemlib EventsAPI')
    def button(self,text,slot,kind=''):
        b=QPushButton(text); b.clicked.connect(slot)
        if kind:b.setObjectName(kind)
        return b
    def set_status(self, text, color):
        self.status.setText(text)
        self.status.setStyleSheet(f'color: {color}; font-weight: 700; background: transparent;')

    def set_activity(self, text, color):
        self.activity.setText(text)
        self.activity.setStyleSheet(f'color: {color}; font-weight: 650; background: transparent;')
    def build_overview(self):
        page=QWidget(); outer=QVBoxLayout(page); outer.setContentsMargins(0,0,0,0); outer.setSpacing(0)
        scroll=QScrollArea(); scroll.setWidgetResizable(True); outer.addWidget(scroll)
        content=QWidget(); v=QVBoxLayout(content); v.setContentsMargins(9,8,9,10); v.setSpacing(7); scroll.setWidget(content)

        def field(label, widget, min_width=120):
            wrap=QWidget(); wrap.setObjectName('fieldLabelWrap')
            # QWidget receives the global QWidget background rule; make this
            # layout-only wrapper transparent so it cannot paint a dark tile.
            wrap.setAutoFillBackground(False)
            wrap.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
            wrap.setStyleSheet("background: transparent;")
            lay=QVBoxLayout(wrap); lay.setContentsMargins(0,0,0,0); lay.setSpacing(3)
            cap=QLabel(label); cap.setSizePolicy(QSizePolicy.Policy.Maximum,QSizePolicy.Policy.Fixed)
            cap.setAutoFillBackground(False)
            cap.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
            cap.setAttribute(Qt.WidgetAttribute.WA_OpaquePaintEvent, False)
            cap.setStyleSheet("background: transparent; border: 0; color: #C5D0DF;")
            widget.setMinimumWidth(min_width); widget.setSizePolicy(QSizePolicy.Policy.Expanding,QSizePolicy.Policy.Fixed)
            lay.addWidget(cap,0,Qt.AlignmentFlag.AlignLeft); lay.addWidget(widget)
            return wrap

        conn=QGroupBox('Подключение к MP SIEM Core'); g=QGridLayout(conn); g.setContentsMargins(10,9,10,8); g.setHorizontalSpacing(10); g.setVerticalSpacing(6)
        self.host=QLineEdit(); self.user=QLineEdit(); self.password=QLineEdit(); self.password.setEchoMode(QLineEdit.EchoMode.Password); self.auth=QComboBox(); self.auth.addItems(['Local','LDAP']); self.timeout=QSpinBox(); self.timeout.setRange(1,600); self.timeout.setValue(120)
        fields=[('Адрес Core',self.host),('Логин',self.user),('Пароль',self.password),('Тип учётной записи',self.auth),('Таймаут, сек.',self.timeout)]
        for i,(label,widget) in enumerate(fields): g.addWidget(field(label,widget,100),0,i)
        actions=QHBoxLayout(); actions.setSpacing(7); actions.addWidget(self.button('Проверить подключение',self.test_connection)); actions.addWidget(self.button('Проверить PDQL',self.test_filter)); actions.addWidget(self.button('Очистить сохранённые данные',self.clear_saved_credentials,'danger')); actions.addStretch(1); g.addLayout(actions,1,0,1,5); v.addWidget(conn)

        period=QGroupBox('Период выгрузки'); p=QGridLayout(period); p.setContentsMargins(10,9,10,8); p.setHorizontalSpacing(10); p.setVerticalSpacing(4)
        self.date_from=QDateTimeEdit(QDateTime.fromString('2026-11-04 00:00','yyyy-MM-dd HH:mm'))
        self.date_to=QDateTimeEdit(QDateTime.fromString('2026-11-19 00:00','yyyy-MM-dd HH:mm'))
        for date_widget in (self.date_from,self.date_to):
            date_widget.setDisplayFormat(DATE_DISPLAY_FORMAT)
            date_widget.setCalendarPopup(True)
            date_widget.setKeyboardTracking(False)
            date_widget.setMinimumWidth(190)
            date_widget.setToolTip('Выбери дату в календаре, а часы и минуты измени в поле.')
            calendar = date_widget.calendarWidget()
            calendar.setGridVisible(True)
            calendar.setFirstDayOfWeek(Qt.DayOfWeek.Monday)
            calendar.setVerticalHeaderFormat(QCalendarWidget.VerticalHeaderFormat.NoVerticalHeader)
            calendar.setAutoFillBackground(True)
            calendar.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, False)
            calendar.setAttribute(Qt.WidgetAttribute.WA_NoSystemBackground, False)
            calendar.setAttribute(Qt.WidgetAttribute.WA_OpaquePaintEvent, True)
            calendar.setWindowOpacity(1.0)
            palette = calendar.palette()
            palette.setColor(QPalette.ColorRole.Window, QColor('#202D42'))
            palette.setColor(QPalette.ColorRole.Base, QColor('#182438'))
            palette.setColor(QPalette.ColorRole.AlternateBase, QColor('#202D42'))
            palette.setColor(QPalette.ColorRole.Text, QColor('#E7EDF5'))
            palette.setColor(QPalette.ColorRole.Button, QColor('#26364D'))
            palette.setColor(QPalette.ColorRole.ButtonText, QColor('#E7EDF5'))
            palette.setColor(QPalette.ColorRole.Highlight, QColor('#42658A'))
            palette.setColor(QPalette.ColorRole.HighlightedText, QColor('#FFFFFF'))
            calendar.setPalette(palette)
            calendar.setStyleSheet("""
                QCalendarWidget { background-color: #202D42; color: #E7EDF5; border: 1px solid #465A73; }
                QCalendarWidget QWidget { background-color: #202D42; color: #E7EDF5; }
                QCalendarWidget QWidget#qt_calendar_navigationbar { background-color: #26364D; }
                QCalendarWidget QToolButton { background-color: #26364D; color: #E7EDF5; border: 1px solid #3A4B61; border-radius: 4px; padding: 4px 7px; font-weight: 600; }
                QCalendarWidget QToolButton:hover { background-color: #354966; border-color: #607995; }
                QCalendarWidget QSpinBox { background-color: #141E2E; color: #E7EDF5; border: 1px solid #3A4B61; border-radius: 4px; padding: 3px 5px; }
                QCalendarWidget QAbstractItemView { background-color: #182438; alternate-background-color: #202D42; color: #E7EDF5; selection-background-color: #42658A; selection-color: #FFFFFF; outline: 0; }
                QCalendarWidget QAbstractItemView:disabled { color: #68778C; }
                QCalendarWidget QHeaderView::section { background-color: #26364D; color: #AEBBD0; border: 0; padding: 5px 2px; font-weight: 600; }
            """)
        self.date_to.setToolTip('Конечная минута включается в выгрузку полностью.')
        self.timezone=QComboBox(); self.timezone.setEditable(False); self.timezone.setMaxVisibleItems(16); self.timezone.addItems(['Europe/Moscow','UTC','Europe/Berlin','Europe/Kaliningrad','Europe/Samara','Europe/Volgograd','Asia/Yekaterinburg','Asia/Omsk','Asia/Novosibirsk','Asia/Krasnoyarsk','Asia/Irkutsk','Asia/Yakutsk','Asia/Vladivostok','Asia/Magadan','Asia/Kamchatka','Europe/London','Europe/Paris','America/New_York','America/Los_Angeles']); self.timezone.setCurrentText('Europe/Moscow')
        for i,(label,widget) in enumerate([('Начало',self.date_from),('Конец (включительно)',self.date_to),('Часовой пояс',self.timezone)]): p.addWidget(field(label,widget,170),0,i)
        v.addWidget(period)

        q=QGroupBox('PDQL-запрос'); ql=QVBoxLayout(q); ql.setContentsMargins(10,8,10,8); ql.setSpacing(5)
        self.query_preview=QPlainTextEdit(); self.query_preview.setReadOnly(True); self.query_preview.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth); self.query_preview.setMaximumHeight(58); self.query_preview.setMinimumHeight(48); self.query_preview.setPlainText(DEFAULT_FILTER); self.query_preview.setFont(QFont('Menlo' if sys.platform=='darwin' else 'Consolas',9)); ql.addWidget(self.query_preview)
        qrow=QHBoxLayout(); qrow.addWidget(QLabel('Поля CSV определяются автоматически из select(...)')); qrow.addStretch(1); qrow.addWidget(self.button('Редактировать PDQL',lambda:self.tabs.setCurrentWidget(self.pdql_tab))); ql.addLayout(qrow); v.addWidget(q)

        api=QGroupBox('Параметры выгрузки'); sg=QGridLayout(api); sg.setContentsMargins(10,9,10,8); sg.setHorizontalSpacing(10); sg.setVerticalSpacing(7)
        self.interval=QSpinBox(); self.interval.setRange(1,10080); self.interval.setValue(30)
        self.page=QSpinBox(); self.page.setRange(1,5000); self.page.setValue(500)
        self.max_window=QSpinBox(); self.max_window.setRange(1,10000000); self.max_window.setValue(200000)
        self.pause=QDoubleSpinBox(); self.pause.setRange(0,60); self.pause.setSingleStep(.1); self.pause.setValue(.5)
        self.workers=QSpinBox(); self.workers.setRange(1,4); self.workers.setValue(1)
        self.retries=QSpinBox(); self.retries.setRange(0,20); self.retries.setValue(3)
        self.mode=QComboBox(); self.mode.addItems(['События','Агрегация'])
        self.agg_limit=QSpinBox(); self.agg_limit.setRange(1,1000000); self.agg_limit.setValue(10000)
        setting_fields=[('Размер окна, мин.',self.interval),('Размер страницы',self.page),('Лимит событий на окно',self.max_window),('Пауза, сек.',self.pause),('Параллельных потоков',self.workers),('Повторных попыток',self.retries),('Тип выгрузки',self.mode),('Лимит строк агрегации',self.agg_limit)]
        for i,(label,widget) in enumerate(setting_fields): sg.addWidget(field(label,widget,95),i//4,i%4)
        v.addWidget(api)

        out=QGroupBox('Сохранение и обработка'); og=QGridLayout(out); og.setContentsMargins(10,9,10,8); og.setHorizontalSpacing(10); og.setVerticalSpacing(5)
        self.outdir=QLineEdit(str(DEFAULT_OUTPUT_DIR)); self.outdir.setMinimumWidth(180)
        path=QWidget(); ph=QHBoxLayout(path); ph.setContentsMargins(0,0,0,0); ph.setSpacing(5); ph.addWidget(self.outdir,1); ph.addWidget(self.button('Обзор…',self.choose_output))
        self.dedupe=QCheckBox('Удалять дубликаты'); self.autosplit=QCheckBox('Дробить проблемные окна автоматически'); self.autosplit.setChecked(True); self.cleanup=QCheckBox('Удалять временные части после объединения')
        og.addWidget(QLabel('Папка результатов'),0,0); og.addWidget(path,1,0)
        checks=QHBoxLayout(); checks.setSpacing(14); checks.addWidget(self.dedupe); checks.addWidget(self.autosplit); checks.addWidget(self.cleanup); checks.addStretch(1)
        og.addLayout(checks,0,1,1,2)
        tools=QHBoxLayout(); tools.setSpacing(6); tools.addWidget(self.button('Сохранить настройки',self.save_settings)); tools.addWidget(self.button('Загрузить настройки',self.load_settings)); tools.addWidget(self.button('Очистить временные JSONL',self.clear_temp)); og.addLayout(tools,1,1,1,2)
        v.addWidget(out)

        actions=QHBoxLayout(); actions.setSpacing(7); self.start_btn=self.button('▶  Запустить / продолжить',self.start_export,'primary'); self.stop_btn=self.button('■  Остановить',self.stop_export,'danger'); self.stop_btn.setEnabled(False); self.retry_btn=self.button('↻  Повторить проблемные окна',self.retry_failed); self.merge_btn=self.button('Собрать результаты',self.merge_results)
        for b in [self.start_btn,self.stop_btn,self.retry_btn,self.merge_btn]: actions.addWidget(b)
        actions.addStretch(1); v.addLayout(actions)
        self.progress=QProgressBar(); v.addWidget(self.progress); self.progress_label=QLabel('Ожидание запуска'); self.stats=QLabel('Событий: 0 · Время: — · Скорость: —'); self.activity=QLabel('● Выгрузка не выполняется'); self.set_activity('● Выгрузка не выполняется', '#91A2BA')
        v.addWidget(self.progress_label); v.addWidget(self.stats); v.addWidget(self.activity)
        v.addStretch(1)
        self.tabs.addTab(page,'Обзор и экспорт')

    def build_pdql(self):
        self.pdql_tab=QWidget(); self.pdql_layout=QVBoxLayout(self.pdql_tab)
        self.pdql_layout.setContentsMargins(14,14,14,14); self.pdql_layout.setSpacing(10)
        row=QHBoxLayout(); title=QLabel('Редактор PDQL'); title.setStyleSheet('font-size:17px;font-weight:700;color:#E7EFF9;background:transparent;')
        row.addWidget(title); row.addStretch(); row.addWidget(self.button('Сохранённые фильтры',self.open_saved_filters)); row.addWidget(self.button('Проверить запрос на Core',self.test_filter,'primary'))
        self.pdql_layout.addLayout(row)
        self.editor=QPlainTextEdit(); self.editor.setObjectName('pdqlEditor')
        self.editor.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
        self.editor.setFont(QFont('Menlo' if sys.platform=='darwin' else 'Consolas',10))
        self.editor.setTabStopDistance(4*self.editor.fontMetrics().horizontalAdvance(' '))
        self.editor.setFixedHeight(227); self.editor.setSizePolicy(QSizePolicy.Policy.Expanding,QSizePolicy.Policy.Fixed)
        self.editor.setPlainText(DEFAULT_FILTER); self.highlighter=PDQLHighlighter(self.editor.document())
        self.editor.textChanged.connect(lambda:self.query_preview.setPlainText(self.editor.toPlainText()))
        self.pdql_layout.addWidget(self.editor)
        self.tabs.addTab(self.pdql_tab,'Редактор PDQL и история')

    def open_saved_filters(self):
        dialog = SavedFiltersDialog(self.editor.toPlainText(), self)
        if dialog.exec() == QDialog.DialogCode.Accepted and dialog.selected_filter is not None:
            self.editor.setPlainText(dialog.selected_filter)
            self.query_preview.setPlainText(dialog.selected_filter)

    def make_table(self,headers):
        t=QTableWidget(0,len(headers)); t.setHorizontalHeaderLabels(headers); t.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch); t.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows); t.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers); return t
    def build_history(self):
        r=QHBoxLayout(); r.addWidget(QLabel('История выгрузок · нажмите на строку, чтобы открыть папку'))
        r.addStretch(); r.addWidget(self.button('Обновить',self.refresh_history))
        self.pdql_layout.addLayout(r)
        self.history=self.make_table(['Дата завершения','Строк','Период','Длительность','Папка'])
        self.history.setWordWrap(False)
        self.history.setCursor(Qt.CursorShape.PointingHandCursor)
        self.history.setToolTip('Нажмите на любую ячейку строки, чтобы открыть папку соответствующей выгрузки в Finder или Проводнике.')
        self.history.cellClicked.connect(self.open_history_folder)
        self.history.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self.history.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        history_header=self.history.horizontalHeader()
        history_header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        for column,width in enumerate((165,85,300,120,560)):
            self.history.setColumnWidth(column,width)
        self.pdql_layout.addWidget(self.history,1)
    def build_logs(self):
        w=QWidget(); self.log_layout=QVBoxLayout(w); self.log_layout.setContentsMargins(10,10,10,10); self.log_layout.setSpacing(7)
        r=QHBoxLayout(); r.addWidget(QLabel('Уровень')); self.level=QComboBox(); self.level.addItems(['Все']); self.level.setMinimumWidth(120); r.addWidget(self.level)
        self.search=QLineEdit(); self.search.setPlaceholderText('Поиск по журналу…'); r.addWidget(self.search,1)
        r.addWidget(self.button('Очистить отображение',self.clear_logs)); self.log_layout.addLayout(r)
        self.log_view=QPlainTextEdit(); self.log_view.setReadOnly(True); self.log_view.setMinimumHeight(130); self.log_layout.addWidget(self.log_view,1)
        self.level.currentTextChanged.connect(self.filter_logs); self.search.textChanged.connect(self.filter_logs)
        self.tabs.addTab(w,'Журнал')

    def build_problems(self):
        r=QHBoxLayout(); self.problem_label=QLabel('Проблемных окон: 0'); r.addWidget(self.problem_label); r.addStretch()
        r.addWidget(self.button('Обновить',self.refresh_problems)); r.addWidget(self.button('Повторить все',self.retry_failed,'primary'))
        self.log_layout.addLayout(r)
        self.problems=self.make_table(['Временное окно','Причина','Статус'])
        self.problems.setFixedHeight(self.editor.height())
        self.problems.setWordWrap(False)
        self.problems.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self.problems.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self.problems.horizontalHeader().setSectionResizeMode(0,QHeaderView.ResizeMode.ResizeToContents)
        self.problems.horizontalHeader().setSectionResizeMode(1,QHeaderView.ResizeMode.Stretch)
        self.problems.horizontalHeader().setSectionResizeMode(2,QHeaderView.ResizeMode.ResizeToContents)
        self.log_layout.addWidget(self.problems,0)
        note=QLabel('Повторная обработка сохраняет ранее полученные страницы. Итоговые файлы обновляются после успешного объединения.')
        note.setStyleSheet('color:#91A2BA;font-size:10px;')
        self.log_layout.addWidget(note)

    def cfg(self):
        c={'core_host':self.host.text(),'username':self.user.text(),'password':self.password.text(),'auth_mode':self.auth.currentText(),'timeout':self.timeout.value(),'date_from':self.date_from.dateTime().toString(DATE_DISPLAY_FORMAT),'date_to':self.date_to.dateTime().toString(DATE_DISPLAY_FORMAT),'timezone':self.timezone.currentText(),'filter':self.editor.toPlainText().strip(),'interval_minutes':self.interval.value(),'page_size':self.page.value(),'max_per_window':self.max_window.value(),'pause_seconds':self.pause.value(),'workers':self.workers.value(),'retries':self.retries.value(),'mode':self.mode.currentText(),'aggregation_limit':self.agg_limit.value(),'output_dir':self.outdir.text(),'deduplicate':self.dedupe.isChecked(),'auto_split':self.autosplit.isChecked(),'cleanup_after_merge':self.cleanup.isChecked()}; c['fields']=extract_select_fields(c['filter']); return c
    def validate(self,c):
        if not c['core_host'].strip() or not c['username'].strip() or not c['password']:raise ValueError('Заполни адрес Core, логин и пароль.')
        if not c['filter']:raise ValueError('PDQL-запрос пуст.')
        if c['mode']=='События' and not c['fields']:raise ValueError('Не удалось извлечь поля из select(...).')
        if parse_dt(c['date_to'],c['timezone'])<parse_dt(c['date_from'],c['timezone']):raise ValueError('Конец периода не может быть раньше начала.')
        if not 1<=c['page_size']<=5000:raise ValueError('Размер страницы должен быть 1–5000.')
        if not 1<=c['workers']<=4:raise ValueError('Количество потоков должно быть от 1 до 4.')
    def launch(self,operation,awake=False,run_mode=None):
        if self.worker and self.worker.isRunning():QMessageBox.warning(self,'Операция выполняется','Дождись завершения текущей операции.');return
        self.stop_event=threading.Event(); c=self.cfg()
        if run_mode:
            run_dir=resolve_run_dir(c['output_dir'],c,run_mode)
            if run_dir is None:
                QMessageBox.warning(self,'Папка выгрузки','Не найдена папка предыдущей выгрузки. Сначала запусти новую выгрузку.')
                return
            c['_run_dir']=str(run_dir)
        c['run_started_at']=datetime.now().isoformat(timespec='seconds'); self.current_started_at=c['run_started_at']; self.current_run_dir=Path(c['_run_dir']).expanduser() if c.get('_run_dir') else None
        self.event_count=0; self.reused_event_count=0; self.found_estimate_sum=0; self.found_estimate_windows=0; self.progress_started=time.monotonic()
        self.started=time.monotonic(); self.progress.setValue(0); self.progress_label.setText('Подготовка…'); self.stats.setText('Событий: 0 · Время: — · Скорость: — · Осталось: рассчитывается…')
        self.worker=ExportWorker(c,operation,self.stop_event); self.worker.log.connect(self.log); self.worker.progress.connect(self.on_progress); self.worker.result.connect(self.on_finished); self.start_btn.setEnabled(False); self.stop_btn.setEnabled(True); self.set_status('● Выполняется операция', '#79B8E5')
        if awake:
            self.prevent_sleep()
            self.set_activity('● ВЫГРУЗКА АКТИВНА — режим сна временно отключён', '#79D6A3')
        else:
            self.set_activity('● Выполняется вспомогательная операция', '#79B8E5')
        self.worker.start()
    def start_export(self):
        c=self.cfg()
        try:self.validate(c)
        except Exception as e:QMessageBox.critical(self,'Параметры выгрузки',str(e));return
        c['run_started_at']=datetime.now().isoformat(timespec='seconds'); self.launch(lambda ex:ex.run(),True,'resume')
    def test_connection(self):
        c=self.cfg()
        if not c['core_host'].strip() or not c['username'].strip() or not c['password']:
            QMessageBox.warning(self,'Подключение','Заполни адрес Core, логин и пароль.'); return
        def task(ex):
            try: ex.test_connection()
            finally: ex.close()
        self.launch(task)
    def test_filter(self):
        c=self.cfg()
        try:self.validate(c)
        except Exception as e:QMessageBox.warning(self,'PDQL',str(e));return
        def task(ex):
            try:ex.connect();ex.test_filter()
            finally:ex.close()
        self.launch(task)
    def stop_export(self):
        if self.worker and self.worker.isRunning():self.stop_event.set();self.stop_btn.setEnabled(False);self.log('[STOP] Запрошена остановка. Активный HTTP-запрос завершится по таймауту.')
    def retry_failed(self):
        try:self.validate(self.cfg())
        except Exception as e:QMessageBox.warning(self,'Повторная обработка',str(e));return
        self.launch(lambda ex:ex.retry_failed_windows(),True,'latest')
    def merge_results(self):
        c=self.cfg();self.launch(lambda ex:ex.merge_aggregation_csv() if c['mode']=='Агрегация' else ex.merge_csv(),False,'latest')
    @staticmethod
    def format_duration(seconds):
        seconds=max(0,int(round(seconds)))
        days,seconds=divmod(seconds,86400)
        hours,seconds=divmod(seconds,3600)
        minutes,seconds=divmod(seconds,60)
        if days: return f'{days} д {hours} ч'
        if hours: return f'{hours} ч {minutes} мин'
        if minutes: return f'{minutes} мин {seconds} сек'
        return f'{seconds} сек'

    @staticmethod
    def format_count(value):
        return 'н/д' if value is None else f'{int(value):,}'.replace(',', ' ')

    def update_live_stats(self):
        elapsed=max(.01,time.monotonic()-(self.started or time.monotonic()))
        speed=self.event_count/elapsed
        estimated_total=None
        if self.found_estimate_windows:
            estimated_total=(self.found_estimate_sum/self.found_estimate_windows)*max(1,self.total)
        remaining=None
        if estimated_total is not None and speed>0:
            remaining=max(0,estimated_total-self.event_count-self.reused_event_count)/speed
        elif self.done>0 and self.total>self.done:
            remaining=(elapsed/self.done)*(self.total-self.done)
        eta=self.format_duration(remaining) if remaining is not None else 'рассчитывается…'
        self.stats.setText(
            f'Новых событий: {self.event_count:,} · Время: {elapsed:.1f} сек. · '
            f'Скорость: {speed:.1f}/сек. · Осталось: ≈ {eta}'
        )

    def on_progress(self,event,p):
        if event=='init':
            self.total=max(1,int(p.get('total',1))); self.done=0
            self.progress.setRange(0,self.total); self.progress.setValue(0)
            self.progress_label.setText(f'Окон: 0 / {self.total}')
            self.progress_started=time.monotonic()
            self.update_live_stats()
        elif event=='window_done':
            self.done=min(self.total,self.done+1); self.progress.setValue(self.done)
            self.progress_label.setText(f'Окон: {self.done} / {self.total} ({self.done*100//max(1,self.total)}%)')
            self.update_live_stats()
        elif event=='events':
            self.event_count+=int(p.get('delta',0)); self.update_live_stats()
        elif event=='existing_events':
            self.reused_event_count+=int(p.get('delta',0)); self.update_live_stats()
        elif event=='found':
            value=p.get('count')
            if value is not None:
                self.found_estimate_sum+=int(value); self.found_estimate_windows+=1
                self.update_live_stats()

    def on_finished(self,ok):
        self.start_btn.setEnabled(True); self.stop_btn.setEnabled(False); self.release_sleep()
        self.set_activity('● Выгрузка не выполняется', '#91A2BA')
        if self.stop_event.is_set():
            self.set_status('● Операция остановлена', '#E6B86A')
        elif ok:
            self.set_status('● Операция завершена', '#79D6A3')
        else:
            self.set_status('● Операция завершилась с ошибкой', '#E58B8B')
        self.refresh_problems(); self.refresh_history()
        elapsed=time.monotonic()-(self.started or time.monotonic())
        report_path=(self.current_run_dir/'export_report.json') if self.current_run_dir else None
        report={}
        if ok and report_path and report_path.is_file():
            try: report=json.loads(report_path.read_text(encoding='utf-8'))
            except Exception: report={}
        if report and str(report.get('started_at') or '') >= str(self.current_started_at or ''):
            stats=report.get('statistics') or {}
            self.stats.setText(
                f'Найдено: {self.format_count(stats.get("found_events"))} · '
                f'Получено: {self.format_count(stats.get("retrieved_events"))} · '
                f'Записано: {self.format_count(stats.get("written_events"))} · '
                f'Время: {elapsed:.1f} сек.'
            )
        elif self.started:
            self.update_live_stats()

    def log(self,msg):
        message=str(msg); self.lines.append(message)
        self.refresh_log_levels(); self.filter_logs()

    def refresh_log_levels(self):
        tags=set()
        for line in self.lines:
            match=re.match(r'^\[([^\]]+)\]',line)
            if match and not re.fullmatch(r'\d+/\d+',match.group(1)): tags.add(match.group(1))
        values=['Все']+sorted(tags,key=str.casefold)
        current=self.level.currentText() if hasattr(self,'level') else 'Все'
        self.level.blockSignals(True); self.level.clear(); self.level.addItems(values)
        self.level.setCurrentText(current if current in values else 'Все')
        self.level.blockSignals(False)

    def clear_logs(self):
        self.lines.clear()
        if hasattr(self,'log_view'): self.log_view.clear()
        self.refresh_log_levels()

    def filter_logs(self):
        if not hasattr(self,'log_view'): return
        level=self.level.currentText(); term=self.search.text().lower()
        def matches(line):
            match=re.match(r'^\[([^\]]+)\]',line)
            return (level=='Все' or (match and match.group(1)==level)) and term in line.lower()
        lines=[line for line in self.lines if matches(line)]
        self.log_view.setPlainText('\n'.join(lines[-6000:]))
        self.log_view.verticalScrollBar().setValue(self.log_view.verticalScrollBar().maximum())

    def choose_output(self):
        p=QFileDialog.getExistingDirectory(self,'Папка результатов',self.outdir.text())
        if p:self.outdir.setText(p);self.refresh_history();self.refresh_problems()
    def refresh_problems(self):
        if not hasattr(self, 'problems'):
            return
        self.problems.setRowCount(0)
        run_dir = latest_run_dir(self.outdir.text())
        path = (run_dir / '.manifest.json') if run_dir else None
        rows = []
        try:
            if path and path.exists():
                m = json.loads(path.read_text(encoding='utf-8'))
                for key, st in m.get('windows', {}).items():
                    if st.get('split_parent') or not (st.get('failed') or (not st.get('completed') and int(st.get('count', 0) or 0) > 0)):
                        continue
                    mt = re.match(r'^\d+_(\d{8}_\d{6})_(\d{8}_\d{6})$', key)
                    rows.append((f'{mt.group(1)} — {mt.group(2)}' if mt else key, str(st.get('error') or 'Окно не завершено'), 'Требуется повтор'))
        except Exception as e:
            self.log(f'[WARN] Ошибка чтения manifest: {e}')
        for vals in rows:
            n = self.problems.rowCount(); self.problems.insertRow(n)
            for j, value in enumerate(vals):
                self.problems.setItem(n, j, QTableWidgetItem(value))
        self.problem_label.setText(f'Проблемных окон: {len(rows)}')

    def refresh_history(self):
        if not hasattr(self,'history'):return
        self.history.setRowCount(0);folder=Path(self.outdir.text()).expanduser()/'history'
        if not folder.exists():return
        path_column_width=560
        entries=[]
        for p in folder.iterdir():
            if not p.is_dir():continue
            try:r=json.loads((p/'export_report.json').read_text(encoding='utf-8'))
            except Exception:continue
            finished=str(r.get('finished_at',''))
            try:
                sort_key=datetime.fromisoformat(finished.replace('Z','+00:00')).timestamp()
            except Exception:
                try:sort_key=(p/'export_report.json').stat().st_mtime
                except OSError:sort_key=p.stat().st_mtime
            entries.append((sort_key,p,r))
        for _sort_key,p,r in sorted(entries,key=lambda item:item[0],reverse=True):
            full_path=str(p)
            vals=[format_dt_display(r.get('finished_at','')),str(r.get('rows_in_result','')),f"{format_dt_display(r.get('date_from',''))} — {format_dt_display(r.get('date_to',''))}",f"{r.get('elapsed_seconds','')} сек.",full_path];n=self.history.rowCount();self.history.insertRow(n)
            for j,x in enumerate(vals):
                item=QTableWidgetItem(str(x))
                item.setToolTip(f'Нажмите, чтобы открыть папку выгрузки: {full_path}')
                if j==0:
                    # Keep the absolute directory separate from the displayed text.
                    item.setData(Qt.ItemDataRole.UserRole, str(p.resolve()))
                if j==4:
                    item.setToolTip(full_path)
                    path_column_width=max(path_column_width,self.history.fontMetrics().horizontalAdvance(full_path)+28)
                self.history.setItem(n,j,item)
        self.history.setColumnWidth(4,path_column_width)

    def open_history_folder(self, row, _column):
        """Open the selected export directory in the native file manager."""
        first_cell = self.history.item(row, 0)
        folder_value = first_cell.data(Qt.ItemDataRole.UserRole) if first_cell else None
        if not folder_value:
            self.log('[WARN] Для выбранной строки истории не найден путь к папке.')
            return

        folder = Path(str(folder_value)).expanduser()
        if not folder.is_dir():
            message = f'Папка выгрузки не найдена или была перемещена:\n{folder}'
            self.log(f'[WARN] {message.replace(chr(10), " ")}')
            QMessageBox.warning(self, 'Папка выгрузки недоступна', message)
            return

        try:
            opened = QDesktopServices.openUrl(QUrl.fromLocalFile(str(folder.resolve())))
        except Exception as exc:
            opened = False
            self.log(f'[ERROR] Не удалось открыть папку выгрузки: {exc}')

        if opened:
            self.log(f'[INFO] Открыта папка выгрузки: {folder}')
        else:
            message = f'Не удалось открыть папку в файловом менеджере:\n{folder}'
            self.log(f'[WARN] {message.replace(chr(10), " ")}')
            QMessageBox.warning(self, 'Не удалось открыть папку', message)

    def apply_settings(self,c):
        mapping={'core_host':self.host,'username':self.user,'auth_mode':self.auth,'timeout':self.timeout,'date_from':self.date_from,'date_to':self.date_to,'timezone':self.timezone,'interval_minutes':self.interval,'page_size':self.page,'max_per_window':self.max_window,'pause_seconds':self.pause,'workers':self.workers,'retries':self.retries,'mode':self.mode,'aggregation_limit':self.agg_limit,'output_dir':self.outdir}
        for k,w in mapping.items():
            if k not in c:continue
            if isinstance(w,QComboBox):w.setCurrentText(str(c[k]))
            elif isinstance(w,QLineEdit):w.setText(str(c[k]))
            elif isinstance(w,QDateTimeEdit):
                value=str(c[k])
                parsed=QDateTime.fromString(value,DATE_DISPLAY_FORMAT)
                if not parsed.isValid():
                    for fmt in ('yyyy-MM-dd HH:mm:ss','yyyy-MM-dd HH:mm','dd.MM.yyyy HH:mm:ss','dd.MM.yyyy HH:mm','dd:MM:yyyy HH:mm'):
                        parsed=QDateTime.fromString(value,fmt)
                        if parsed.isValid():break
                if parsed.isValid():w.setDateTime(parsed)
                else:raise ValueError(f'Не удалось загрузить дату «{value}». Ожидается формат ДД.ММ.ГГГГ ЧЧ:ММ.')
            else:w.setValue(c[k])
        for k,w in [('deduplicate',self.dedupe),('auto_split',self.autosplit),('cleanup_after_merge',self.cleanup)]:
            if k in c:w.setChecked(bool(c[k]))
        if 'filter' in c:self.editor.setPlainText(c['filter']);self.query_preview.setPlainText(c['filter'])
        self.password.clear()
    def save_settings(self):
        p,_=QFileDialog.getSaveFileName(self,'Сохранить настройки','mp_siem_settings.json','JSON (*.json)')
        if p:
            c=self.cfg();c.pop('password',None);c.pop('username',None);Path(p).write_text(json.dumps(c,ensure_ascii=False,indent=2),encoding='utf-8');self.log(f'[INFO] Настройки сохранены без логина и пароля: {p}')
    def load_settings(self):
        p,_=QFileDialog.getOpenFileName(self,'Загрузить настройки','','JSON (*.json)')
        if p:
            try:self.apply_settings(json.loads(Path(p).read_text(encoding='utf-8')));self.log(f'[INFO] Настройки загружены: {p}')
            except Exception as e:QMessageBox.critical(self,'Загрузка',str(e))
    def load_local(self):
        p=Path.home()/'.mp_siem_exporter_pyside6.json'
        if p.exists():
            try:self.apply_settings(json.loads(p.read_text(encoding='utf-8')))
            except Exception as e:self.log(f'[WARN] Не удалось загрузить локальные настройки: {e}')
    def save_local(self):
        c=self.cfg();c.pop('password',None)
        if self._privacy_cleared:
            c.pop('username',None)
        try:(Path.home()/'.mp_siem_exporter_pyside6.json').write_text(json.dumps(c,ensure_ascii=False,indent=2),encoding='utf-8')
        except Exception:pass

    def clear_saved_credentials(self):
        if self.worker and self.worker.isRunning():
            QMessageBox.warning(self,'Очистка учётных данных','Сначала дождись завершения текущей операции.')
            return
        answer=QMessageBox.question(
            self,
            'Очистка учётных данных',
            'Будут очищены логин и пароль в окне программы, логин будет удалён из локальных настроек и файлов настроек/истории выгрузок в папке проекта и выбранной папке результатов. Пароль приложение не сохраняет. Продолжить?',
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No
        )
        if answer != QMessageBox.StandardButton.Yes:
            return

        self.user.clear()
        self.password.clear()
        self._privacy_cleared=True
        changed=0
        errors=[]
        local_file=Path.home()/'.mp_siem_exporter_pyside6.json'
        try:
            if local_file.exists():
                try:
                    data=json.loads(local_file.read_text(encoding='utf-8'))
                    if isinstance(data,dict):
                        data.pop('username',None); data.pop('password',None)
                        local_file.write_text(json.dumps(data,ensure_ascii=False,indent=2),encoding='utf-8')
                        changed+=1
                except Exception as exc:
                    errors.append(f'{local_file}: {exc}')

            roots=[Path(__file__).resolve().parent,Path(self.outdir.text()).expanduser()]
            seen=set()
            for root in roots:
                if not root.exists() or not root.is_dir():
                    continue
                for candidate in root.rglob('*.json'):
                    try:
                        # Avoid reading large SIEM data/catalog files during credential cleanup.
                        if candidate.stat().st_size > 2 * 1024 * 1024:
                            continue
                        resolved=candidate.resolve()
                        if resolved in seen:
                            continue
                        seen.add(resolved)
                        # Only touch app settings/history JSON; never alter event data JSON.
                        data=json.loads(candidate.read_text(encoding='utf-8'))
                        if not isinstance(data,dict):
                            continue
                        is_app_settings=(candidate.name=='export_settings.json'
                            or candidate.name.startswith('mp_siem_settings')
                            or {'core_host','auth_mode','date_from','timezone'}.issubset(data.keys()))
                        if not is_app_settings:
                            continue
                        if 'username' in data or 'password' in data:
                            data.pop('username',None); data.pop('password',None)
                            candidate.write_text(json.dumps(data,ensure_ascii=False,indent=2),encoding='utf-8')
                            changed+=1
                    except Exception as exc:
                        errors.append(f'{candidate}: {exc}')
        except Exception as exc:
            errors.append(str(exc))

        self.log(f'[CLEAN] Учётные данные очищены. Обработано файлов настроек: {changed}. Пароль в файлы приложения не записывался.')
        if errors:
            QMessageBox.warning(self,'Очистка завершена с предупреждениями',
                'Часть файлов не удалось обработать:\n'+'\n'.join(errors[:8]))
        else:
            QMessageBox.information(self,'Очистка завершена',
                f'Логин и пароль очищены из интерфейса. Обработано файлов настроек: {changed}. При закрытии программы логин повторно сохранён не будет.')

    def clear_temp(self):
        if self.worker and self.worker.isRunning():
            QMessageBox.warning(self, 'Очистка', 'Нельзя очищать временные данные во время операции.')
            return
        run_dir = latest_run_dir(self.outdir.text())
        if run_dir is None:
            QMessageBox.information(self, 'Очистка', 'Папок выгрузок пока нет.')
            return
        folder = run_dir / 'json_parts'
        files = (list(folder.glob('*_page_*.jsonl')) + list(folder.glob('*_page_*.tmp'))) if folder.exists() else []
        size = sum(p.stat().st_size for p in files if p.exists())
        answer = QMessageBox.question(
            self, 'Очистка временных JSONL',
            f'Папка выгрузки:\n{run_dir}\n\nУдалить {len(files)} временных файлов ({size/1024/1024:.2f} МБ)?\nИтоговые events.csv, events_all.jsonl, отчёты, настройки и PDQL-запрос сохранятся.',
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No
        )
        if answer == QMessageBox.StandardButton.Yes:
            self.launch(lambda ex: ex.clear_temp_jsonl(), False, 'latest')

    def prevent_sleep(self):
        try:
            if sys.platform=='darwin':self.sleep_guard=subprocess.Popen(['caffeinate','-dimsu'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            elif sys.platform=='win32':
                import ctypes;ctypes.windll.kernel32.SetThreadExecutionState(0x80000001)
        except Exception as e:self.log(f'[WARN] Не удалось отключить сон: {e}')
    def release_sleep(self):
        try:
            if sys.platform=='darwin' and self.sleep_guard:self.sleep_guard.terminate();self.sleep_guard.wait(timeout=2);self.sleep_guard=None
            elif sys.platform=='win32':
                import ctypes;ctypes.windll.kernel32.SetThreadExecutionState(0x80000000)
        except Exception:pass
    def closeEvent(self,event):
        if self.worker and self.worker.isRunning():
            if QMessageBox.question(self,'Выход','Выгрузка ещё выполняется. Запросить остановку и выйти?')!=QMessageBox.StandardButton.Yes:event.ignore();return
            self.stop_event.set(); self.stop_btn.setEnabled(False)
            if not self.worker.wait(30000):
                QMessageBox.information(self,'Остановка выгрузки','Операция ещё завершает текущий запрос. Закрой приложение после завершения остановки.')
                event.ignore(); return
        self.release_sleep();self.save_local();event.accept()

def main():
    app=QApplication(sys.argv);app.setApplicationName('MP SIEM Exporter');win=MainWindow();win.show();sys.exit(app.exec())
if __name__=='__main__':main()
