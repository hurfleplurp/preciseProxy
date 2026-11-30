@echo off
rem Builds PreciseProxy into .\dist  (needs the .NET SDK 6+ or Visual Studio 2022)
dotnet build "%~dp0src\PreciseProxy\PreciseProxy.csproj" -c Release -o "%~dp0dist" || exit /b 1
echo.
echo Built: %~dp0dist\PreciseProxy.exe
