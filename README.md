# LAGuard

- [`artifact/`](artifact/README.md): code that reproduces every table, figure and number of the paper's evaluation.
- [`dataset/`](dataset/README.md): the labelled, pseudonymised network traces it runs on.
- [`unreal-plugin/LAGuard/`](unreal-plugin/LAGuard/README.md): the detectors as an Unreal Engine server-side plugin.

```bash
cd artifact
pip install -r requirements.txt
python reproduce.py --data ../dataset --out results
```
