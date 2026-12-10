@echo off
cd /d "%~dp0"
title Cloudflare Cache Purge
node server.js --open
pause
