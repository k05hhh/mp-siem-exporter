import unittest
import json
import tempfile
import threading
from pathlib import Path
from exporter_core import parse_dt, format_dt_display, epoch, inclusive_minute_end_exclusive, get_field, extract_select_fields, resolve_run_dir, Exporter

class HelpersTest(unittest.TestCase):
    def test_timezone_epoch(self):
        self.assertEqual(epoch(parse_dt('2026-11-04 00:00','Europe/Moscow')),1793739600)
    def test_new_datetime_input_format(self):
        self.assertEqual(epoch(parse_dt('04.11.2026 00:00','Europe/Moscow')),1793739600)
    def test_history_datetime_display_format(self):
        self.assertEqual(format_dt_display('2026-11-04T00:00:00+03:00'),'04.11.2026 00:00')

    def test_legacy_colon_datetime_is_still_supported(self):
        self.assertEqual(epoch(parse_dt('04:11:2026 00:00','Europe/Moscow')),1793739600)
        self.assertEqual(format_dt_display('04:11:2026 00:00'),'04.11.2026 00:00')
    def test_inclusive_end_includes_the_selected_minute(self):
        selected_end = parse_dt('04:11:2026 23:59', 'Europe/Moscow')
        exclusive_boundary = inclusive_minute_end_exclusive(selected_end)
        self.assertEqual(exclusive_boundary.strftime('%d.%m.%Y %H:%M'), '05.11.2026 00:00')
        self.assertEqual((exclusive_boundary - selected_end).total_seconds(), 60)

    def test_same_start_and_end_is_a_valid_one_minute_period(self):
        from datetime import timedelta
        start = parse_dt('04:11:2026 10:15', 'Europe/Moscow')
        selected_end = parse_dt('04:11:2026 10:15', 'Europe/Moscow')
        self.assertEqual(inclusive_minute_end_exclusive(selected_end) - start, timedelta(minutes=1))
    def test_nested_field(self):
        self.assertEqual(get_field({'src':{'ip':'1.2.3.4'}},'src.ip'),'1.2.3.4')
    def test_slash_field(self):
        self.assertEqual(get_field({'src/ip':'1.2.3.4'},'src.ip'),'1.2.3.4')
    def test_pdql_select_fields(self):
        self.assertEqual(extract_select_fields('select(time, src.ip, event_src.vendor)'),['time','src.ip','event_src.vendor'])



class ExportStatisticsTest(unittest.TestCase):
    def make_exporter(self):
        exporter = Exporter.__new__(Exporter)
        exporter.c = {'mode': 'События'}
        exporter.manifest = {
            'windows': {
                'window_1': {'completed': True, 'count': 120, 'found_count': 125},
                'window_2': {'completed': True, 'count': 80, 'found_count': 90},
                'split_parent': {'completed': True, 'split_parent': True, 'count': 200, 'found_count': 220},
            }
        }
        return exporter

    def test_comparison_counts_exclude_split_parent(self):
        stats = self.make_exporter().collect_export_statistics(175)
        self.assertEqual(stats['found_events'], 215)
        self.assertEqual(stats['retrieved_events'], 200)
        self.assertEqual(stats['written_events'], 175)
        self.assertEqual(stats['deduplicated_events'], 25)

    def test_found_count_is_unknown_if_a_window_has_no_server_total(self):
        exporter = self.make_exporter()
        exporter.manifest['windows']['window_2']['found_count'] = None
        stats = exporter.collect_export_statistics(175)
        self.assertIsNone(stats['found_events'])
        self.assertEqual(stats['retrieved_events'], 200)
    def test_worker_manifest_updates_do_not_overwrite_other_workers(self):
        with tempfile.TemporaryDirectory() as folder:
            cfg = {'output_dir': folder, '_run_dir': folder, 'core_host': 'core'}
            first = Exporter(cfg, lambda _line: None, threading.Event())
            second = Exporter(cfg, lambda _line: None, threading.Event())

            first.manifest['windows']['window_a'] = {'completed': False}
            first.save_manifest()
            second.manifest['windows']['window_b'] = {'completed': True}
            second.save_manifest()
            first.manifest['windows']['window_a'] = {'completed': True}
            first.save_manifest()

            saved = json.loads((Path(folder) / '.manifest.json').read_text(encoding='utf-8'))
            self.assertTrue(saved['windows']['window_a']['completed'])
            self.assertTrue(saved['windows']['window_b']['completed'])


class RunFolderNamingTest(unittest.TestCase):
    def test_run_folders_use_three_digit_sequence(self):
        with tempfile.TemporaryDirectory() as folder:
            cfg = {'output_dir': folder, 'core_host': 'core', 'filter': 'searchProc("x")'}
            first = resolve_run_dir(folder, cfg, 'new')
            second = resolve_run_dir(folder, cfg, 'new')
            self.assertRegex(first.name, r'^001_\d{8}_\d{6}$')
            self.assertRegex(second.name, r'^002_\d{8}_\d{6}$')



if __name__ == '__main__': unittest.main()
