import hashlib
import hmac
import re
from urllib.parse import parse_qsl, quote, unquote, urlsplit, urlunsplit

import publicsuffix2


EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9.!#$%&'*+/=?^_`{|}~-])"
    r"[A-Za-z0-9!#$%&'*+/^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/^_`{|}~-]+)*"
    r"@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}"
)
URL_RE = re.compile(r"\b(?:(?:https?|ftp)://?|mailto:)[^\s'\"<>]+", re.IGNORECASE)
LOCALHOST_RE = re.compile(
    r"(?:^|[.])(?:localhost|local|internal|corp|lan|home\.arpa)$", re.IGNORECASE)
PERSONAL_QUERY_KEYS = frozenset((
    'email', 'e-mail', 'mail', 'u', 'user', 'username', 'user_id', 'userid', 'account',
    'account_id', 'member', 'member_id', 'profile', 'profile_id', 'customer',
    'customer_id', 'employee', 'employee_id', 'recipient', 'to', 'cc', 'bcc'
))
ACCOUNT_VALUE_RE = re.compile(r'[A-Za-z0-9_.-]{3,}(?:@[A-Za-z0-9_.-]+)?')


class GraphPseudonymizer:
    """Build one replacement table for a graph and apply it during export.

    The case identifier is part of the HMAC key. The same original value therefore gets
    the same replacement throughout one case, while different cases cannot compare their
    outputs to rediscover the shared identifier.
    """

    def __init__(self, case_id):
        if not isinstance(case_id, str) or not case_id.strip():
            raise ValueError('A non-empty case_id is required when pseudonymization is enabled.')
        self.case_id = case_id
        self.key = b'unfurl-graph-pseudonymization-v1\x00' + case_id.encode('utf-8')
        self.replacements = {}
        self.typed_aliases = {}
        self.entries = []
        self.counters = {}

    def pseudonymize_graph(self, nodes):
        for node in nodes:
            self.collect_from_node(node)

        return [self.transform_node(node) for node in nodes]

    def collect_from_node(self, node):
        data_type = getattr(node, 'data_type', None)
        value = getattr(node, 'value', None)

        if not isinstance(value, str):
            return

        if data_type in ('email', 'mailto.email.multiple'):
            for email in self.emails_from_value(value):
                self.register_email(email)
        elif data_type in (
                'url.hostname', 'url.authority', 'url.domain', 'url.subdomain', 'url.tld'):
            self.register_host(value)
        elif data_type in ('url.username', 'url.password'):
            kind = 'url-user' if data_type == 'url.username' else 'url-password'
            self.register_secret(value, kind)
        elif data_type == 'url':
            self.collect_from_url(value)
        else:
            self.collect_from_text(value)

        label = getattr(node, 'label', None)
        hover = getattr(node, 'hover', None)
        if isinstance(label, str):
            self.collect_from_text(label)

    def collect_from_text(self, text):
        for url in URL_RE.findall(text):
            self.collect_from_url(unquote(url))
        for email in EMAIL_RE.findall(text):
            self.register_email(email)

    def collect_from_url(self, value):
        if value.lower().startswith('mailto:'):
            for email in self.emails_from_mailto(value):
                self.register_email(email)
            return

        try:
            parsed = urlsplit(value)
        except ValueError:
            self.collect_from_text(value)
            return

        if parsed.username:
            self.register_secret(unquote(parsed.username), 'url-user')
        if parsed.password:
            self.register_secret(unquote(parsed.password), 'url-password')
        if parsed.hostname:
            self.register_host(parsed.hostname)

        if parsed.query:
            for name, value in parse_qsl(parsed.query, keep_blank_values=True):
                self.collect_personal_query_value(name, value)
        if parsed.fragment:
            self.collect_from_text(unquote(parsed.fragment))

        for email in EMAIL_RE.findall(unquote(value)):
            self.register_email(email)

    @staticmethod
    def emails_from_value(value):
        return [email.strip() for email in value.replace(';', ',').split(',') if email.strip()]

    @staticmethod
    def emails_from_mailto(value):
        headers, _, rest = value.partition('?')
        raw_to = headers[7:] if headers.lower().startswith('mailto:') else ''
        emails = GraphPseudonymizer.emails_from_value(raw_to)
        for field in rest.split('&'):
            name, separator, field_value = field.partition('=')
            if separator and name.lower() in ('to', 'cc', 'bcc'):
                emails.extend(GraphPseudonymizer.emails_from_value(unquote(field_value)))
        return emails

    def register_email(self, email):
        original_email = email.strip()
        if '@' not in email:
            return

        local_part, _, domain = email.rpartition('@')
        local_part = unquote(local_part)
        domain = domain.lower().rstrip('.')
        if not local_part or not domain:
            return

        local_alias = self.alias_for_email_local(local_part)
        if self.is_public_domain(domain):
            self.register_replacement(domain, domain)
            replacement = f'{local_alias}@{domain}'
        else:
            replacement = f'{local_alias}@{self.register_host(domain)}'
        self.register_replacement(original_email, replacement)

    def register_host(self, host):
        host = unquote(str(host)).strip().lower().rstrip('.')
        if not host:
            return host

        if self.is_public_domain(host):
            if host not in self.replacements:
                self.register_replacement(host, host)
            return host

        return self.register_value(host, 'domain')

    def register_secret(self, value, kind):
        value = unquote(str(value))
        if value:
            return self.register_value(value, kind)
        return value

    def collect_personal_query_value(self, name, value):
        if not value:
            return
        if EMAIL_RE.fullmatch(value):
            self.register_email(value)
            return
        if name.lower() in PERSONAL_QUERY_KEYS and ACCOUNT_VALUE_RE.fullmatch(value):
            self.register_value(value, 'identifier')
            return
        self.collect_from_text(value)

    def alias_for_email_local(self, local_part):
        key = ('email-local', local_part)
        if key in self.typed_aliases:
            return self.typed_aliases[key]
        return self.register_value(local_part, 'email-local')

    def register_value(self, value, kind):
        value = str(value)
        key = (kind, value)
        if key in self.typed_aliases:
            return self.typed_aliases[key]

        count = self.counters.get(kind, 0) + 1
        self.counters[kind] = count
        message = f'{kind}\x00{value}'.encode('utf-8')
        digest = hmac.new(self.key, message, hashlib.sha256).hexdigest()[:16]
        alias = f'{kind.upper()}-{count:03d}-{digest}'
        self.typed_aliases[key] = alias
        self.register_replacement(value, alias)
        return alias

    def register_replacement(self, original, replacement):
        if original not in self.replacements:
            self.replacements[original] = replacement
            self.entries.append((original, replacement))
        return self.replacements[original]

    @staticmethod
    def is_public_domain(domain):
        domain = domain.lower().rstrip('.')
        if LOCALHOST_RE.search(domain):
            return False
        try:
            registrable_domain = publicsuffix2.get_sld(domain)
        except Exception:
            registrable_domain = None
        return bool(registrable_domain) and registrable_domain == domain

    def transform_node(self, node):
        transformed = node.to_dict().copy()
        for field in ('value', 'label', 'key'):
            if isinstance(transformed.get(field), str):
                transformed[field] = self.replace_text(transformed[field])
        return transformed

    def replace_text(self, text):
        replaced = text

        def replace_url(match):
            return self.replace_url(match.group(0))

        def replace_email(match):
            return self.replacements.get(match.group(0), match.group(0))

        replaced = URL_RE.sub(replace_url, replaced)
        replaced = EMAIL_RE.sub(replace_email, replaced)

        for original, replacement in sorted(
                self.entries, key=lambda entry: len(entry[0]), reverse=True):
            if len(original) >= 3 and original in replaced:
                replaced = replaced.replace(original, replacement)
                encoded = quote(original, safe='')
                if encoded != original and encoded in replaced:
                    replaced = replaced.replace(encoded, quote(replacement, safe=''))

        return replaced

    def replace_url(self, url):
        decoded = unquote(url)
        if decoded.lower().startswith('mailto:'):
            replaced = decoded
            for email in self.emails_from_mailto(decoded):
                alias = self.replacements.get(email)
                if alias:
                    replaced = replaced.replace(email, alias)
            return replaced

        try:
            parsed = urlsplit(decoded)
        except ValueError:
            return self.replace_text(decoded)

        hostname = parsed.hostname
        if not hostname:
            return self.replace_text(decoded)

        host_alias = self.register_host(hostname)
        netloc = parsed.netloc
        if parsed.port is not None:
            netloc = netloc.rsplit(':', 1)[0]
            port_text = f':{parsed.port}'
        else:
            port_text = ''

        userinfo = ''
        if parsed.username is not None:
            username = self.register_secret(unquote(parsed.username), 'url-user')
            password = ''
            if parsed.password is not None:
                password = ':' + self.register_secret(unquote(parsed.password), 'url-password')
            userinfo = f'{quote(username, safe="")}{password}@'

        transformed = list(parsed)
        transformed[1] = f'{userinfo}{quote(host_alias, safe=".")}{port_text}'
        return urlunsplit(transformed)
