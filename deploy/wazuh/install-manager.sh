#!/bin/sh
# Installs the agent-tag rules on a Wazuh manager (single node, or the master node of a cluster).
#
#   sh install-manager.sh [--root /var/ossec] [--no-restart]
#
# It copies the rules to etc/rules, creates the two CDB lists the rules read (empty, so the manager
# starts before the first list is written), adds them to <ruleset> in ossec.conf (once; a copy of
# ossec.conf is kept next to it), checks the configuration with wazuh-analysisd -t and restarts the
# manager. Run it as root, from the directory that holds agent-tag_rules.xml (rules/wazuh/ of the
# repository, or the files of a release). Safe to run again.
set -eu

root=/var/ossec
restart=yes
while [ $# -gt 0 ]; do
  case "$1" in
    --root) root="${2:?--root needs a directory}"; shift 2 ;;
    --no-restart) restart=no; shift ;;
    -h | --help) sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "install-manager: unknown argument $1 (see --help)" >&2; exit 2 ;;
  esac
done

here="$(cd "$(dirname "$0")" && pwd)"
rules=""
for d in "$here" "$here/../../rules/wazuh"; do
  if [ -f "$d/agent-tag_rules.xml" ]; then rules="$d/agent-tag_rules.xml"; break; fi
done
if [ -z "$rules" ]; then
  echo "install-manager: agent-tag_rules.xml not found next to this script or in ../../rules/wazuh" >&2
  exit 1
fi
if [ ! -f "$root/etc/ossec.conf" ] || [ ! -x "$root/bin/wazuh-analysisd" ]; then
  echo "install-manager: $root is not a Wazuh manager installation (no etc/ossec.conf or bin/wazuh-analysisd); use --root" >&2
  exit 1
fi

owner="$(stat -c '%U:%G' "$root/etc/rules/local_rules.xml" 2>/dev/null || echo root:wazuh)"

cp "$rules" "$root/etc/rules/agent-tag_rules.xml"
chown "$owner" "$root/etc/rules/agent-tag_rules.xml"
chmod 660 "$root/etc/rules/agent-tag_rules.xml"
echo "installed $root/etc/rules/agent-tag_rules.xml"

# The lists: the revoked tag ids ('agent-tag list --revoked --cdb') and the verdicts the wazuh-cdb
# connector pushes. An existing list is left alone.
for list in agent-tag-revoked agent-tag-verdicts; do
  if [ ! -e "$root/etc/lists/$list" ]; then
    : > "$root/etc/lists/$list"
    chown "$owner" "$root/etc/lists/$list"
    chmod 660 "$root/etc/lists/$list"
    echo "created the empty list $root/etc/lists/$list"
  fi
done

conf="$root/etc/ossec.conf"
if ! grep -q 'etc/lists/agent-tag-revoked' "$conf" || ! grep -q 'etc/lists/agent-tag-verdicts' "$conf"; then
  cp -p "$conf" "$conf.agent-tag-backup"
  # Drop a half-done earlier edit, then add both lists at the end of <ruleset>.
  sed -i '/<list>etc\/lists\/agent-tag-\(revoked\|verdicts\)<\/list>/d' "$conf"
  sed -i '0,/<\/ruleset>/s#^\( *\)</ruleset>#\1  <list>etc/lists/agent-tag-revoked</list>\n\1  <list>etc/lists/agent-tag-verdicts</list>\n\1</ruleset>#' "$conf"
  echo "added both lists to <ruleset> in $conf (a copy is $conf.agent-tag-backup)"
fi
if ! grep -q 'etc/lists/agent-tag-verdicts' "$conf"; then
  echo "install-manager: could not find </ruleset> in $conf: add <list>etc/lists/agent-tag-revoked</list> and <list>etc/lists/agent-tag-verdicts</list> to <ruleset> yourself" >&2
  exit 1
fi

"$root/bin/wazuh-analysisd" -t
echo "the configuration is valid"

if [ "$restart" = yes ]; then
  "$root/bin/wazuh-control" restart
  echo "restarted the manager"
else
  echo "not restarted: restart the manager (wazuh-control restart) to load the rules"
fi
