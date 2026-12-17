@echo off
title ShieldDNS - Ad Blocking DNS
cd /d %~dp0
if not exist shielddns.json shielddns.exe init
echo Starting ShieldDNS... Rules auto-update every 12 hours.
echo For whole-home blocking run as Admin: shielddns.exe run --dns 0.0.0.0:53
shielddns.exe run
pause
