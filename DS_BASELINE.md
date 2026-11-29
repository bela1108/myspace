Native baseline: python -m pytest -q -o addopts= -p no:cacheprovider tests/test_ds_native_baseline.py

The original binary fixture tests require separately provisioned sample files. FAT images in the upstream tree may be Git LFS pointer files; dnfile compiled sample executables may be absent. The generated baseline uses only safe in-memory data. These missing fixtures are environment limitations, not task failures.
