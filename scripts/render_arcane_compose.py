"""Render self-contained Arcane Compose without oversized Dockerfile lines."""
import base64
from pathlib import Path
import textwrap

BASE = Path(__file__).resolve().parents[1]
docker = (BASE / 'Dockerfile').read_text()
inline = ''
for index, name in enumerate(('app.py', 'index.html', 'cloudflare-zones.template.json', 'providers.py', 'provider-catalog.json', 'provider-ui.js')):
    marker = 'ARC_FILE_' + str(index)
    encoded = '\n'.join(textwrap.wrap(base64.b64encode((BASE / name).read_bytes()).decode(), 76))
    inline += "COPY <<'" + marker + "' /tmp/arc-file.b64\n" + encoded + '\n' + marker + '\n'
    inline += 'RUN python -c "import base64,pathlib; pathlib.Path(\'/app/' + name + '\').write_bytes(base64.b64decode(pathlib.Path(\'/tmp/arc-file.b64\').read_bytes()))" && rm /tmp/arc-file.b64\n'
docker = '# syntax=docker/dockerfile:1\n' + docker.replace('COPY app.py index.html cloudflare-zones.template.json providers.py provider-catalog.json provider-ui.js ./\n', inline)
compose = (BASE / 'compose.yaml').read_text().replace('    build: .\n',
    '    pull_policy: build\n    build:\n      context: .\n      dockerfile_inline: |\n' +
    ''.join('        ' + line + '\n' for line in docker.replace('$', '$$').splitlines()))
compose = compose.replace('${ARC_ADMIN_PASSWORD:?Set ARC_ADMIN_PASSWORD in Arcane Environment before deployment}', '${ARC_ADMIN_PASSWORD:-}')
(BASE / 'compose.arcane.yaml').write_text(compose)
assert max(map(len, docker.splitlines())) < 512
