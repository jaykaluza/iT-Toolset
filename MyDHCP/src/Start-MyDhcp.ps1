#Requires -Version 5.1
<#
.SYNOPSIS
  Starts My DHCP: a local web page that shows DHCP servers, offers and all DHCP activity.
.EXAMPLE
  .\Start-MyDhcp.ps1
.EXAMPLE
  .\Start-MyDhcp.ps1 -NoBrowser
.NOTES
  Run from an elevated PowerShell (Run as Administrator) to allow Renew and offer discovery.
  Listens on 127.0.0.1 only. Press Ctrl+C to stop.
#>
[CmdletBinding()]
param(
    [string]$ConfigPath = (Join-Path $PSScriptRoot '..\config\mydhcp.config.json'),
    [switch]$NoBrowser
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'MyDhcp.Server.psm1') -Force
Start-MyDhcpServer -WebRoot (Join-Path $PSScriptRoot 'web') -ConfigPath $ConfigPath -NoBrowser:$NoBrowser
