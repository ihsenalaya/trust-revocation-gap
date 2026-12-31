"""Only the run identifier differs from the verified 38 launcher."""
from pathlib import Path
import hashlib

parent=Path(__file__).resolve().parents[1]/'regrant38'/'prepare.py'
src=parent.read_bytes().replace(b'\r\n',b'\n')
if hashlib.sha256(src).hexdigest()!='e06c62ab7922aff089b75566432109f9754a5d18f0938d07dd054513ef33e824':
    raise ValueError('launcher mismatch')
if src.count(b'trg32-rx-[ab]38[1-9][a-z]')!=1:
    raise ValueError('run format')
if __name__=='__main__':
    exec(compile(src.replace(b'trg32-rx-[ab]38[1-9][a-z]', b'trg32-rx-[ab]39[123][a-z]'), str(parent), 'exec'))
