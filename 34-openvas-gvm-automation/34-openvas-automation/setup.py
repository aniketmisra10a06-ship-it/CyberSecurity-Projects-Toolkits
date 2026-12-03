from setuptools import setup, find_packages

setup(
    name="openvas-gvm-automation",
    version="1.0.0",
    description="Automation for scheduling and reporting OpenVAS/GVM scans against authorized targets via GMP.",
    packages=find_packages(exclude=["tests*"]),
    python_requires=">=3.9",
    install_requires=["python-gvm>=24.0,<25.0", "lxml>=4.9"],
    entry_points={
        "console_scripts": [
            "gvm-automate=gvmautomate.cli:main",
        ],
    },
)
