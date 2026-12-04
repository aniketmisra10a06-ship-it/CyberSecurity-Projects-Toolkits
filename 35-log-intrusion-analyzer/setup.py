from setuptools import setup, find_packages

setup(
    name="network-log-intrusion-analyzer",
    version="1.0.0",
    description="Parses local web/SSH/firewall logs and flags suspicious patterns (blue-team analysis tool).",
    packages=find_packages(exclude=["tests*"]),
    python_requires=">=3.9",
    entry_points={
        "console_scripts": [
            "log-analyzer=loganalyzer.cli:main",
        ],
    },
)
