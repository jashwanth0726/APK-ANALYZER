# APK-ANALYZER

Static Android APK malware-capability analyzer.

* Project: [`apkscan/`](apkscan/README.md)
* Registry data: [`registries/`](registries/)
* Registry seed builder: [`tools/build_registries.py`](tools/build_registries.py)
* Interpretation decisions: [`apkscan/docs/ASSUMPTIONS.md`](apkscan/docs/ASSUMPTIONS.md)

```bash
pip install -e apkscan
apkscan analyze sample.apk -o out/
```

The tool never executes, installs or emulates the sample.
