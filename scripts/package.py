"""Build the two offline source distributions from an explicit, secret-free file list."""
from pathlib import Path
import re
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parents[1]
VERSION = re.search(r"__version__ = '([^']+)'", (ROOT / 'tracelens/__init__.py').read_text()).group(1)
COMMON = [
    'tracelens/workspace.py','tracelens/static/shell.js','tracelens/static/workspace.js',
    'tracelens/static/library.js','tracelens/static/product.css',
    'CHANGELOG.md','docs/README.md','docs/product.md','docs/backup.md','docs/local.md','docs/development.md','scripts/workspace_backup.py',
    'docs/brand/banner.png','docs/brand/social-preview.png','docs/welcome-v1.png','tracelens/static/mark.png','docs/workbench-v1.png','docs/investigation-v1.png',
    'tracelens/market.py','tracelens/operations.py','tracelens/opsclock.py',
    'tracelens/static/market.js','tracelens/static/operations.js','tracelens/static/operations.css',
    'docs/operations.md','docs/market-v0.9.2.png','docs/operations-v0.9.2.png',
    'tracelens/desk.py','tracelens/handoffs.py','tracelens/static/desk.js','tracelens/static/desk.css',
    'docs/desk.md','docs/desk-v0.9.1.png',
    'tracelens/playbooks.py','tracelens/workflow.py','tracelens/workflow_steps.py',
    'tracelens/static/playbooks.js','tracelens/static/playbooks.css','tracelens/static/canvas.js',
    'docs/playbooks.md','docs/playbooks-v0.9.png',
    'tracelens/evaluation.py','tracelens/replay.py','tracelens/quality.py','tracelens/comparison.py',
    'tracelens/benchmarks.py','tracelens/static/evaluation.js','tracelens/static/evaluation.css',
    'docs/evaluation.md','docs/evaluation-v0.8.2.png','docs/v1-release-plan.md',
    'tracelens/profiles.py', 'tracelens/models.py', 'tracelens/static/management.js', 'tracelens/static/management.css',
    'docs/management.md', 'docs/management-v0.8.1.png',
    'tracelens/collaboration.py', 'tracelens/analysts.py', 'tracelens/adviser.py',
    'tracelens/static/collab.js', 'tracelens/static/collab.css', 'docs/collaboration.md', 'docs/collaboration-v0.8.png',
    'tracelens/exchange.py', 'tracelens/graph.py', 'tracelens/stixio.py', 'tracelens/taxii.py',
    'tracelens/static/graph.js', 'tracelens/static/exchange.js', 'tracelens/static/exchange.css',
    'tracelens/static/cytoscape.min.js', 'docs/cytoscape-LICENSE.txt', 'docs/exchange.md', 'docs/graph-v0.7.2.png',
    'tracelens/telemetry.py', 'tracelens/providers.py', 'tracelens/static/fusion.js', 'tracelens/static/fusion.css',
    'docs/fusion.md', 'docs/fusion-v0.7.1.png', 'docs/dns.csv', 'docs/endpoint.csv',
    'README.md', 'docs/intelligence.md','docs/intelligence-v0.7.png','docs/indicators.csv', 'docs/memory.md', 'docs/memory-v0.6.png', 'docs/mcp.md', 'docs/mcp-v0.5.png', 'docs/watch.md', 'docs/watch-v0.4.png', 'docs/agent-v0.3.png', 'docs/architecture.md', 'docs/demo-case.md', 'docs/deployment.md',
    'tracelens/__init__.py', 'tracelens/agent.py', 'tracelens/connectors.py', 'tracelens/indicators.py', 'tracelens/intelligence.py',
    'tracelens/static/intel.js', 'tracelens/static/intel.css', 'tracelens/memory.py', 'tracelens/memory_index.py',
    'tracelens/static/memory.css','tracelens/static/memory.js', 'tracelens/mcp_gateway.py', 'tracelens/mcp_protocol.py',
    'tracelens/mcp_tools.py', 'tracelens/static/mcp.css', 'tracelens/static/mcp.js', 'tracelens/watch.py', 'tracelens/notify.py',
    'tracelens/static/watch.js', 'tracelens/static/watch.css', 'tracelens/ai.py', 'tracelens/demo.py',
    'tracelens/evidence.py', 'tracelens/investigation.py', 'tracelens/server.py',
    'tracelens/storage.py', 'tracelens/tdp.py', 'tracelens/static/agent.js',
    'tracelens/static/app.js', 'tracelens/static/ui.js', 'tracelens/static/index.html',
    'tracelens/static/scene.svg','tracelens/static/favicon.svg', 'tracelens/static/style.css',
]
EDITIONS = {
    'Local': ['run.py', 'start.command', 'start.bat', '.env.example', 'pyproject.toml'],
    'Team': ['tracelens/team.py', 'Dockerfile', '.dockerignore', 'compose.yaml', 'deploy/Caddyfile', 'deploy/gateway.sh',
             'deploy/add-user.sh', 'deploy/team.env.example'],
}


def package(edition, paths):
    name = f'TraceLens-{edition}-v{VERSION}'
    output = ROOT / 'dist' / (name + '.zip')
    output.parent.mkdir(exist_ok=True)
    with ZipFile(output, 'w', compression=ZIP_DEFLATED) as archive:
        for path in COMMON + paths:
            source = ROOT / path
            if source.is_symlink() or not source.is_file():
                raise ValueError('Missing or unexpected distribution file: ' + path)
            archive.write(source, name + '/' + path)
        if edition == 'Team':
            archive.writestr(name + '/START-HERE.md',
                             '# TraceLens Team\n\n请按[私有部署指南](docs/deployment.md)创建账号并启动 Docker Compose。\n')
    with ZipFile(output) as archive:
        if archive.testzip() is not None:
            raise ValueError('Invalid distribution archive')
    print(output)


if __name__ == '__main__':
    for edition, extra in EDITIONS.items():
        package(edition, extra)
