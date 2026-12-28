import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
for p in (HERE, HERE.parents[1]):          # tests/prices (helpers) and backend/ (minutelens_api)
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))
