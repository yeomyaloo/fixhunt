@echo off
rem Start the MCP server on Windows: try python, then py -3, then python3.
rem python3 is often a Microsoft Store shortcut that does not run, so it goes last.
python -c "import sys; sys.exit(sys.version_info < (3, 6))" >nul 2>&1 && (python "%~dp0server.py" %* & exit /b)
py -3 -c "import sys" >nul 2>&1 && (py -3 "%~dp0server.py" %* & exit /b)
python3 -c "import sys; sys.exit(sys.version_info < (3, 6))" >nul 2>&1 && (python3 "%~dp0server.py" %* & exit /b)
echo Python 3.6 or later not found (python, py -3, python3) 1>&2
exit /b 127
