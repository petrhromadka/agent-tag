@echo off
rem agent-tag active response for Wazuh: Windows.
rem Wazuh runs this on the agent that raised an alert and writes the alert to its standard input. It hands
rem the message to 'agent-tag respond', which checks that the process of the alert is the one running on
rem this machine before it flags or stops it. Copy it to
rem   C:\Program Files (x86)\ossec-agent\active-response\bin\agent-tag-ar.cmd
rem and install agent-tag as C:\Program Files\agent-tag\agent-tag.exe, or set AGENT_TAG_BIN. It does nothing
rem until the active-response of deploy/wazuh/active-response.conf is enabled. Not run on Windows yet.
if defined AGENT_TAG_BIN (
  "%AGENT_TAG_BIN%" respond --wazuh
  exit /b %ERRORLEVEL%
)
if exist "C:\Program Files\agent-tag\agent-tag.exe" (
  "C:\Program Files\agent-tag\agent-tag.exe" respond --wazuh
  exit /b %ERRORLEVEL%
)
echo agent-tag-ar: agent-tag.exe is not installed: put it in C:\Program Files\agent-tag or set AGENT_TAG_BIN 1>&2
exit /b 1
