# Microsoft ICSpector integration

Microsoft ICSpector remains an external MIT-licensed dependency. This repository records and
verifies an exact upstream commit but does not vendor or modify Microsoft's source.

Run the setup script from PowerShell:

```powershell
.\scripts\setup_icspector.ps1
```

The script clones the reviewed commit into the ignored `.tools/icspector/source` directory and
creates a separate Python 3.10 virtual environment at `.tools/icspector/venv`. Its dependency file
also replaces ICSpector's moving `pycomm3@dev` reference with a reviewed commit. On Windows,
ICSpector's unmaintained `netifaces==0.11.0` source package is replaced by the pinned, import-
compatible `netifaces2==0.0.22` wheel; the setup script verifies the `netifaces` API before success.

Verify the command line without contacting a controller:

```powershell
.\scripts\icspector.ps1 --help
.\scripts\icspector.ps1 CodeSysV3 --help
```

Neither help command performs discovery or opens a PLC connection. Network acquisition remains
available only through the allowlisted `drift capture` workflow.
