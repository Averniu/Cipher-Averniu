# -*- coding: utf-8 -*-
from setuptools import setup

setup(
    name="averniu-cipher",
    version="1.0.0",
    description="256-bit file, folder, and script encryption vault with GUI and keyless runner builder",
    author="Averniu",
    py_modules=["averniu_cipher"],
    install_requires=[],
    entry_points={
        "gui_scripts": [
            "averniu-cipher = averniu_cipher:main",
        ],
    },
    classifiers=[
        "Programming Language :: Python :: 2.7+",
        "Operating System :: Microsoft :: Windows",
        "Topic :: Security :: Cryptography",
    ],
)