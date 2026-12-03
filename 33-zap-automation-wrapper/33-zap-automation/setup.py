from setuptools import setup, find_packages

setup(
    name="zap-automation-wrapper",
    version="1.0.0",
    description="Automation wrapper for running OWASP ZAP baseline/full scans against authorized targets via its REST API.",
    packages=find_packages(exclude=["tests*"]),
    python_requires=">=3.9",
    install_requires=["requests>=2.31"],
    entry_points={
        "console_scripts": [
            "zap-automate=zapautomate.cli:main",
        ],
    },
)
