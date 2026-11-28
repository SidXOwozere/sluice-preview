import hashlib
import re


def sha(data):return hashlib.sha256(data).hexdigest()


def read_health(folder, pin):
    if not isinstance(pin,str) or not re.fullmatch('[0-9a-f]{64}',pin):
        raise ValueError('Invalid health report digest.')
    path = folder/f'health-{pin}.json'
    if path.resolve()!=path or not path.is_file():
        raise ValueError('Missing or linked health receipt.')
    data = path.read_bytes()
    if sha(data)!=pin:raise ValueError('Saved health receipt differs from its digest.')
    return data
