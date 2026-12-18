from urllib.parse import urlsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler
from urllib.error import HTTPError
import csv
import io
import re

RULES = {
    'Content-Security-Policy': 'Set a suitable enforced CSP.',
    'Strict-Transport-Security': 'Enable HSTS on HTTPS after testing.',
    'X-Frame-Options': 'Use DENY or SAMEORIGIN, or CSP frame-ancestors.',
    'X-Content-Type-Options': 'Set nosniff.',
    'Referrer-Policy': 'Choose an appropriate restrictive policy.',
    'Permissions-Policy': 'Disable features the site does not need.',
}


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def analyze(headers, scheme):
    values = {k.lower(): v.strip() for k, v in headers.items()}
    rows = []

    for name, advice in RULES.items():
        value = values.get(name.lower(), '')
        status = 'Present'

        if name == 'Strict-Transport-Security' and scheme != 'https':
            status = 'N/A (HTTP)'
        elif not value:
            status = 'Missing'
        elif name == 'X-Content-Type-Options' and value.lower() != 'nosniff':
            status = 'Review'
        elif name == 'X-Frame-Options' and value.upper() not in {'DENY', 'SAMEORIGIN'}:
            status = 'Review'
        elif name == 'Strict-Transport-Security':
            match = re.search(r'(?:^|;)\s*max-age\s*=\s*(\d+)', value, re.I)
            if not match or int(match.group(1)) == 0:
                status = 'Review'

        rows.append({
            'Header': name,
            'Status': status,
            'Recommendation': advice
        })

    return rows


def scan(url):
    url = url.strip()
    parsed = urlsplit(url)

    if (
        parsed.scheme not in ('http', 'https')
        or not parsed.hostname
        or parsed.username
        or parsed.password
    ):
        raise ValueError('Enter an HTTP(S) URL without credentials.')

    request = Request(url, headers={'User-Agent': 'HeaderShield/1.0'})
    opener = build_opener(NoRedirect())

    try:
        with opener.open(request, timeout=8) as response:
            return response.status, analyze(response.headers, parsed.scheme)
    except HTTPError as response:
        with response:
            return response.code, analyze(response.headers, parsed.scheme)


def score(rows):
    applicable = [r for r in rows if r['Status'] != 'N/A (HTTP)']
    present = sum(r['Status'] == 'Present' for r in applicable)
    return round(100 * present / len(applicable)) if applicable else 0


def csv_report(rows):
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=['Header', 'Status', 'Recommendation'])
    writer.writeheader()
    writer.writerows(rows)
    return output.getvalue()