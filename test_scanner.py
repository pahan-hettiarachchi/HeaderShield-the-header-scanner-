import threading
import unittest
from http.server import HTTPServer
from demo_server import DemoHandler
from scanner import analyze, scan, score, csv_report


class HeaderTests(unittest.TestCase):
    def test_missing(self):
        self.assertEqual(score(analyze({}, 'https')), 0)

    def test_case_insensitive(self):
        rows = analyze({'x-content-type-options': 'nosniff'}, 'https')
        self.assertEqual(rows[3]['Status'], 'Present')

    def test_weak_values(self):
        rows = analyze({
            'X-Frame-Options': 'ALLOWALL',
            'Strict-Transport-Security': 'max-age=0'
        }, 'https')
        self.assertEqual(rows[1]['Status'], 'Review')
        self.assertEqual(rows[2]['Status'], 'Review')

    def test_invalid_url(self):
        with self.assertRaises(ValueError):
            scan('file:///example.txt')

    def test_local_server(self):
        server = HTTPServer(('127.0.0.1', 0), DemoHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f'http://127.0.0.1:{server.server_port}'
        try:
            status, basic = scan(base + '/basic')
            self.assertEqual((status, score(basic)), (200, 0))

            status, protected = scan(base + '/protected')
            self.assertEqual((status, score(protected)), (200, 100))

            self.assertIn('N/A (HTTP)', csv_report(protected))
            self.assertEqual(scan(base + '/redirect')[0], 302)
        finally:
            server.shutdown()
            server.server_close()
            thread.join()


if __name__ == '__main__':
    unittest.main()