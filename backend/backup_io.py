"""Bounded backup preview and remote-download primitives for admin routes."""
import hashlib
import os
import re
import tempfile

CHUNK_SIZE = 1024 * 1024
# Import parsing still materializes SQL and its statements. Keep remote input
# below a practical bound even though staged local uploads permit up to 2 GiB.
MAX_REMOTE_IMPORT_BYTES = 128 * 1024 * 1024


def tls_verification(body):
    """Default to verified TLS; only an explicit JSON false disables it."""
    value = body.get('verify_tls', True)
    if type(value) is not bool:
        raise ValueError('verify_tls must be a boolean')
    return value


async def download_backup(response, max_bytes, progress=None):
    """Stream an HTTP response to a private temporary file, returning path/size/hash.

    The caller owns the returned file and must unlink it in a finally block.
    Content-Length is only an early check; the actual decoded stream is bounded.
    """
    length = response.headers.get('content-length')
    if length is not None:
        try:
            length = int(length)
        except ValueError as exc:
            raise ValueError('Invalid remote Content-Length') from exc
        if length < 0 or length > max_bytes:
            raise ValueError('Remote export exceeds maximum size')
    fd, path = tempfile.mkstemp(prefix='remote-import-', suffix='.sql')
    size = 0
    digest = hashlib.sha256()
    try:
        with os.fdopen(fd, 'wb') as out:
            async for chunk in response.aiter_bytes(chunk_size=CHUNK_SIZE):
                size += len(chunk)
                if size > max_bytes:
                    raise ValueError('Remote export exceeds maximum size')
                out.write(chunk)
                digest.update(chunk)
                if progress:
                    progress(size)
        if size < 10:
            raise ValueError('Remote server returned empty export')
        return path, size, digest.hexdigest()
    except BaseException:
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
        raise


def read_import_backup(path, max_bytes=MAX_REMOTE_IMPORT_BYTES):
    """Read staged input for the legacy importer with a hard allocation bound."""
    with open(path, 'rb') as stream:
        content = stream.read(max_bytes + 1)
    if len(content) > max_bytes:
        raise ValueError('Remote export exceeds maximum size')
    return content


def preview_file(path, max_bytes):
    """Count INSERT and setval statements without retaining SQL statement bodies."""
    size = os.path.getsize(path)
    if size > max_bytes:
        raise ValueError('Backup exceeds maximum size')
    with open(path, 'rb') as raw:
        header = raw.read(min(size, 81920)).decode('utf-8', errors='ignore')
    export_date = source_instance = None
    for line in header.splitlines()[:20]:
        if line.startswith('-- Exported:'):
            export_date = line.split(':', 1)[1].strip()
        elif line.startswith('-- Source-Instance:'):
            source_instance = line.split(':', 1)[1].strip()

    tables, sequences = {}, 0
    insert = re.compile(r'INSERT\s+INTO\s+"?(\w+)"?', re.IGNORECASE)
    setval = re.compile(r'SELECT\s+setval', re.IGNORECASE)
    prefix = []
    prefix_len = 0

    def finish():
        nonlocal prefix_len, sequences
        stmt = ''.join(prefix).strip()
        match = insert.match(stmt)
        if match:
            name = match.group(1)
            tables[name] = tables.get(name, 0) + 1
        elif setval.match(stmt):
            sequences += 1
        prefix.clear()
        prefix_len = 0

    def append(char):
        nonlocal prefix_len
        if not prefix and char.isspace():
            return
        if prefix_len < 512:
            prefix.append(char)
            prefix_len += 1

    def chars(stream):
        while True:
            block = stream.read(65536)
            if not block:
                return
            yield from block

    with open(path, 'r', encoding='utf-8', newline='') as stream:
        iterator = iter(chars(stream))
        char = next(iterator, None)
        state = 'normal'
        escaped = False
        while char is not None:
            following = next(iterator, None)
            consume = False
            if state == 'line':
                if char == '\n':
                    state = 'normal'
            elif state == 'block':
                if char == '*' and following == '/':
                    state, consume = 'normal', True
            elif state == 'string':
                append(char)
                if escaped and char == '\\' and following is not None:
                    append(following)
                    consume = True
                elif char == "'":
                    if following == "'":
                        append(following)
                        consume = True
                    else:
                        state = 'normal'
            elif char in ('E', 'e') and following == "'":
                append(char)
                append(following)
                state, escaped, consume = 'string', True, True
            elif char == "'":
                append(char)
                state, escaped = 'string', False
            elif char == '-' and following == '-':
                state, consume = 'line', True
            elif char == '/' and following == '*':
                state, consume = 'block', True
            elif char == ';':
                finish()
            else:
                append(char)
            char = next(iterator, None) if consume else following
    finish()
    return {
        'valid': True, 'export_date': export_date, 'source_instance': source_instance,
        'tables': tables, 'table_count': len(tables), 'total_rows': sum(tables.values()),
        'sequence_updates': sequences, 'file_size_bytes': size,
    }
