from setuptools import setup, find_packages

setup(
    name="shodan-asset-exposure-monitor",
    version="1.0.0",
    description="Monitors your own IPs/domains for newly exposed services using Shodan's existing index.",
    packages=find_packages(exclude=["tests*"]),
    python_requires=">=3.9",
    install_requires=["requests>=2.31"],
    entry_points={
        "console_scripts": [
            "shodan-monitor=shodanmonitor.cli:main",
        ],
    },
)
