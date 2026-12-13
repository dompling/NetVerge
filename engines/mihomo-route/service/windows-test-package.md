# NetVerge MITM Windows x64 test package

Extract the ZIP to a fixed folder. Use PowerShell 7 and keep this folder separate from your normal NetVerge installation. The test client requires the distinct Windows service `clash_verge_service_dev` and stores its profile under `io.github.dompling.netverge.mitm-test`. Before opening any profile or service connection it verifies its compiled service name, pipe and storage namespace against the test bundle ID. A client built with the upstream production IPC is rejected, not redirected. Ordinary builds retain the 2.8.2 product client. Only the Windows test feature selects the client pinned to the same 2.8.1 revision as the isolated fixture service. The feature does not install a service or enable script execution. CI requires the test EXE to exit 0 in preflight and the normal release EXE to verify its own identity and reject the test switch with exit 78. Neither preflight starts a service or opens the user profile.

```powershell
./NetVerge-MITM.ps1 -Action Install
./NetVerge-MITM.ps1 -Action Run
```

Enable TUN and select Rule mode. Close the app, then run the command below from an elevated PowerShell session. The first run creates the local bootstrap with an empty hostname list.

```powershell
./NetVerge-MITM.ps1 -Action Run -Bootstrap ./mitm-bootstrap.yaml
```

In the MITM page, save an explicit hostname selection. Toggle Windows MITM service mode and restart the app from the page. The test does not install a trusted certificate. Use the existing certificate controls only when you want to trust the test CA.

The test package includes the contained QuickJS script runner and Windows job launcher.
Check the complete packaged runner inventory and hashes with
`./NetVerge-MITM.ps1 -Action VerifyScripts`. This verifies consistency with
the package manifest, not a digital signature. The runner is not yet connected
to live HTTP traffic; approving a module or granting session consent does not
execute scripts in this increment.

Close the app before changing the installed version. To upgrade, extract the new ZIP into the same test folder and run `-Action Install` again. Keep the prior ZIP so you can re-extract it in the same folder and reinstall it for rollback. If the MITM switch was enabled, re-save the service-mode selection with the intended version after replacing the approved core. The switch binds the expected core digest.

Run `./NetVerge-MITM.ps1 -Action Uninstall` to remove the development service and approved test cores. The app files and your local development profile are kept.
