#!/usr/bin/env python3
"""Validate handoff contracts, skill headers and task graph without third-party tools."""
import json
import re
from pathlib import Path
from status import validate

ROOT=Path(__file__).resolve().parents[1]
required=['AGENTS.md','CLAUDE.md','GEMINI.md','IMPLEMENTATION_PLAN.md','STATUS.md',
          'docs/REQUIREMENTS.md','docs/ARCHITECTURE.md','docs/API.md','docs/HANDOFF.md','docs/AI_SKILLS.md',
          '.github/copilot-instructions.md','.cursor/rules/project.mdc','.windsurfrules']
for name in required:
    assert (ROOT/name).is_file(),f'Missing {name}'
validate(json.loads((ROOT/'docs/project-state.json').read_text()))
skills=list((ROOT/'.agents/skills').glob('*/SKILL.md'))
assert len(skills)>=1,'No skills'
for path in skills:
    text=path.read_text();parts=text.split('---',2)
    assert len(parts)==3 and not parts[0].strip(),f'Frontmatter {path}'
    fields=dict(re.findall(r'^(name|description):\s*(.+)$',parts[1],re.M))
    assert fields.get('name')==path.parent.name,f'Name {path}'
    assert re.fullmatch('[a-z0-9-]{1,63}',fields['name']),f'Invalid name {path}'
    assert len(fields.get('description',''))>15,f'Description {path}'
    assert not re.search(r'\bTODO\s*:',text),f'Unfinished scaffold {path}'
    assert f'.agents/skills/{path.parent.name}/SKILL.md' in (ROOT/'docs/AI_SKILLS.md').read_text()
for path in [ROOT/'README.md',ROOT/'STATUS.md',*list((ROOT/'docs').rglob('*.md'))]:
    if not path.exists():continue
    for target in re.findall(r'\]\(([^)]+)\)',path.read_text()):
        if re.match(r'^(https?://|#|mailto:)',target):continue
        assert (path.parent/target.split('#')[0]).resolve().exists(),f'Broken link: {path.relative_to(ROOT)} -> {target}'
print(f'OK: {len(required)} entrypoint/contracts, {len(skills)} skills, task graph valid')
