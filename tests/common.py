import tempfile
from functools import lru_cache

from blue.pipeline import Pipeline, load_assets, train

detector = lru_cache(train)


def pipeline():
    return Pipeline(detector(), load_assets(), tempfile.mkdtemp())
