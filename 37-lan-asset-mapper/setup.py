from setuptools import setup, find_packages

setup(
    name="lan-asset-mapper",
    version="1.0.0",
    description="ARP-based device discovery and asset inventory tracking for your own LAN.",
    packages=find_packages(exclude=["tests*"]),
    python_requires=">=3.9",
    install_requires=["scapy>=2.5"],
    entry_points={
        "console_scripts": [
            "lan-mapper=lanmapper.cli:main",
        ],
    },
)
