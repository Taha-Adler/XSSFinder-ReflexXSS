from setuptools import setup

setup(
    name="ReflexXSS",
    version="1.0",
    py_modules=["xss"],
    entry_points={
        'console_scripts': [
            'reflexxss=xss:cli_main',
        ],
    },
    install_requires=[
        "aiohttp",
        "beautifulsoup4",
        "async-timeout",
    ],
    python_requires='>=3.9',
)

