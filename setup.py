from setuptools import setup, find_packages

setup(
    name="cloudrift",
    version="0.1.0",
    description="AWS IAM Privilege Escalation Path Finder",
    author="fury",
    packages=find_packages(),
    python_requires=">=3.10",
    install_requires=[
        "boto3>=1.35.0",
        "colorama>=0.4.6",
    ],
    entry_points={
        "console_scripts": [
            "cloudrift=cloudrift.cli:main",
        ],
    },
)
