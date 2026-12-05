python
import glob
for f in glob.glob('**/Dockerfile*', recursive=True):
    t = open(f).read()
    if 'archive.debian.org' not in t and 'apt-get update' in t:
        t = t.replace('apt-get update',
            'sed -i "s|deb.debian.org|archive.debian.org|g;s|security.debian.org|archive.debian.org|g;/bullseye-updates/d" /etc/apt/sources.list && apt-get -o Acquire::Check-Valid-Until=false update')
        open(f,'w').write(t); print('fixed', f)