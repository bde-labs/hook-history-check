from typing import List, Tuple
from .analyze import Finding
from .history import Commit


def render(commits: List[Commit], findings: List[Finding]) -> Tuple[str, int]:
    if not findings:
        return 'no install-hook signals\n', 0
    return ''.join(item.text + '\n' for item in findings) + 'summary: {} findings in {} commits\n'.format(len(findings), len(commits)), 1
