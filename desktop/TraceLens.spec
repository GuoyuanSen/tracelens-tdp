# Build from the repository root. Only the Local edition and its static assets are bundled.
from pathlib import Path
import sys

root = Path(SPECPATH).parent
sys.path.insert(0, str(root))
from tracelens import __version__

icon = str(root / 'build' / 'icon.png')
if sys.platform == 'win32':
    from PIL import Image
    with Image.open(icon) as image:
        image.save(root / 'build' / 'TraceLens.ico', sizes=[(s,s) for s in (16,24,32,48,64,128,256)])
a = Analysis([str(root / 'desktop' / 'launcher.py')], pathex=[str(root)],
             datas=[(str(root / 'tracelens' / 'static'), 'tracelens/static')], excludes=['tracelens.team'])
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, [('X utf8', None, 'OPTION')], exclude_binaries=True, name='TraceLens',
          console=False, upx=False, icon=icon)
executables = [exe]
if sys.platform == 'win32':
    # A windowed Windows bootloader has no standard streams. Ship a separate console entry.
    executables.append(EXE(pyz, a.scripts, [('X utf8', None, 'OPTION')], exclude_binaries=True,
                           name='TraceLens-MCP', console=True, upx=False, icon=icon))
bundle = COLLECT(*executables, a.binaries, a.datas, strip=False, upx=False, name='TraceLens')
if sys.platform == 'darwin':
    app = BUNDLE(bundle, name='TraceLens.app', icon=icon, version=__version__,
                 bundle_identifier='io.github.guoyuansen.tracelens',
                 info_plist={'CFBundleDisplayName': 'TraceLens', 'NSHighResolutionCapable': True})
