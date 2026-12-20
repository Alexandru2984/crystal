#!/usr/bin/env python3
"""Exercise deployment activation/rollback with stubbed service and build boundaries."""
from pathlib import Path
import json
import os
import shutil
import subprocess
import sys
import tempfile

SOURCE = Path(__file__).resolve().parent / 'deploy.sh'


def run(*args, cwd, env=None, expected=0):
    result = subprocess.run(args, cwd=cwd, env=env, text=True, capture_output=True)
    assert result.returncode == expected, (result.returncode, result.stdout, result.stderr)
    return result.stdout.strip()


def executable(path, body):
    path.write_text(body)
    path.chmod(0o755)


def scenario(healthy):
    with tempfile.TemporaryDirectory(prefix='crystal-deploy-test-') as name:
        root = Path(name)
        (root / 'scripts').mkdir()
        shutil.copy2(SOURCE, root / 'scripts/deploy.sh')
        (root / 'scripts/verify.py').write_text('# Build/protocol tests are exercised separately.\n')
        for directory in ['traffic-analyzer/src', 'traffic-analyzer/public', '.releases/legacy']:
            (root / directory).mkdir(parents=True, exist_ok=True)
        for file in ['src/index.html', 'src/login.html', 'public/test.txt']:
            (root / 'traffic-analyzer' / file).write_text('fixture')
        (root / '.gitignore').write_text('.releases/\n.build-cache/\n.deploy.lock\n')
        (root / '.releases/current').symlink_to('legacy')
        run('git', 'init', '-q', cwd=root)
        run('git', 'add', '.', cwd=root)
        run('git', '-c', 'user.name=Deployment Fixture', '-c', 'user.email=fixture@example.invalid', 'commit', '-qm', 'fixture', cwd=root)
        sha = run('git', 'rev-parse', 'HEAD', cwd=root)
        commands = root / 'commands'
        commands.mkdir()
        executable(commands / 'crystal', '#!' + sys.executable + '\nfrom pathlib import Path\nimport sys\nif "-o" in sys.argv:\n p=Path(sys.argv[sys.argv.index("-o")+1]);p.write_text("#!/bin/sh\\nexit 0\\n");p.chmod(0o755)\n')
        for command in ['node', 'shards', 'sleep']:
            executable(commands / command, '#!/bin/sh\nexit 0\n')
        executable(commands / 'systemctl', '#!/bin/sh\nif [ "$1" = "--no-ask-password" ] && [ "$2" = "restart" ]; then\n  printf "restart\\n" >> "$DEPLOY_TEST_RESTARTS"\nfi\nexit 0\n')
        executable(commands / 'sudo', '#!/bin/sh\nprintf "sudo-should-not-run\\n" >&2\nexit 99\n')
        executable(commands / 'curl', '#!/bin/sh\nprintf \'{"status":"ok"}\'\n' if healthy else '#!/bin/sh\nexit 1\n')
        env = {**os.environ, 'PATH': str(commands) + os.pathsep + os.environ['PATH'], 'DEPLOY_TEST_RESTARTS': str(root / 'restarts')}
        run('bash', str(root / 'scripts/deploy.sh'), '--skip-pull', cwd=root, env=env, expected=0 if healthy else 1)
        assert os.readlink(root / '.releases/current') == (sha if healthy else 'legacy')
        restarts = (root / 'restarts').read_text().splitlines()
        assert len(restarts) == (1 if healthy else 2)
        if healthy:
            assert (root / '.releases' / sha / 'bin/analyzer').stat().st_mode & 0o111
            assert (root / '.releases' / sha).stat().st_mode & 0o005 == 0o005
            run('bash', str(root / 'scripts/deploy.sh'), '--skip-pull', cwd=root, env=env)
            assert (root / 'restarts').read_text().splitlines() == restarts
            (root / 'traffic-analyzer/public/test.txt').write_text('dirty')
            run('bash', str(root / 'scripts/deploy.sh'), '--skip-pull', cwd=root, env=env, expected=65)
            assert os.readlink(root / '.releases/current') == sha


scenario(True)
scenario(False)
print('Deployment: activation, traversable release, duplicate SHA skip, dirty checkout refusal and failed-health rollback passed.')
