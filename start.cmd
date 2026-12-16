@echo off
rem Double-click to start the simulator and open it in the browser.
cd /d "%~dp0"

docker info >nul 2>&1
if errorlevel 1 (
  echo Docker isn't running. Start Docker Desktop, wait until it is ready, then try again.
  pause
  exit /b 1
)

echo Starting the simulator. The first time takes a few minutes.
docker compose up --build -d
if errorlevel 1 (
  echo.
  echo It didn't start. The lines above say why.
  pause
  exit /b 1
)

echo Waiting for the console...
for /l %%i in (1,1,60) do (
  curl -s -f -o nul http://localhost:3000 && goto ready
  ping -n 2 127.0.0.1 >nul
)
echo The console isn't answering. To see why, run: docker compose logs frontend
pause
exit /b 1

:ready
start "" http://localhost:3000
