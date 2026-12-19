from setuptools import find_packages, setup

setup(
    name="kanjo",
    version="1.0.0",
    description="KANJO Python Security and Cryptography Toolkit",
    author="KANJO",
    packages=find_packages(),
    python_requires=">=3.8",
    install_requires=["cryptography>=42.0.0"],
    classifiers=[
        "Programming Language :: Python :: 3",
        "Operating System :: OS Independent",
    ],
)
