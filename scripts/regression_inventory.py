"""Compare this repository's static unittest declarations to its recorded verbose run."""
import ast
from pathlib import Path
import re


def verify_results(files):
    """Read declarations without importing or running the candidate test suite."""
    expected=set()
    for path,source in files.items():
        if not re.fullmatch(r'(tests|legacy)/(?:\w+/)*test\w*\.py',path):
            continue
        module=path[:-3].replace('/','.')
        try:
            tree=ast.parse(source,filename=path)
        except (SyntaxError,ValueError) as exc:
            raise ValueError('unreadable test module') from exc
        for cls in tree.body:
            if not isinstance(cls,ast.ClassDef):
                continue
            for node in cls.body:
                if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)) and node.name.startswith('test'):
                    name=f'{module}.{cls.name}.{node.name}'
                    if name in expected:
                        raise ValueError('duplicate test declaration')
                    expected.add(name)

    text=files['evidence/regression.txt'].decode('utf-8')
    lines=text.splitlines()
    if (not expected or len(lines)!=len(expected)+5 or lines[-5:-3]!=['','-'*70]
            or not re.fullmatch(rf'Ran {len(expected)} tests in [0-9]+\.[0-9]+s',lines[-3])
            or lines[-2:]!=['','OK']):
        raise ValueError('incomplete regression record')
    for line in lines[:-5]:
        match=re.fullmatch(r'(test\w*) \(([\w.]+)\.\1\) \.\.\. ok',line)
        if not match:
            raise ValueError('unexpected regression result')
        name=match[2]+'.'+match[1]
        if name not in expected:
            raise ValueError('unexpected or repeated test')
        expected.remove(name)
    if expected:
        raise ValueError('missing tests')


if __name__=='__main__':
    from scripts.release import contents
    verify_results(contents(Path.cwd()))
