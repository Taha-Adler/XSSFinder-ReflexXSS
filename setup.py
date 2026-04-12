from setuptools import setup

setup(
    name="ReflexXSS",
    version="2.0",
    py_modules=["xss"],
    entry_points={
        'console_scripts': [
            'reflexxss=xss:cli_main',
        ],
    },
    install_requires=[
        "aiohttp>=3.8.0",
        "beautifulsoup4>=4.11.0",
        "async-timeout>=4.0.0",
        "requests>=2.28.0",
        "selenium>=4.8.0",
        "playwright>=1.30.0",
        "jinja2>=3.1.0",
        "pyyaml>=6.0",
        "cryptography>=40.0.0",
        "lxml>=4.9.0",
        "pillow>=9.5.0",
        "flask>=2.3.0",
        "sqlalchemy>=2.0.0",
    ],
    python_requires='>=3.9',
)

