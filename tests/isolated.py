"""Run legacy integration scripts in a disposable working directory."""

import os
from tempfile import TemporaryDirectory
from functools import wraps


def sandbox(function):
    @wraps(function)
    def isolated(*args, **kwargs):
        from core.database import engine
        from sqlalchemy import create_engine
        from core.database import SessionLocal

        old = os.getcwd()
        with TemporaryDirectory() as tmp:
            os.chdir(tmp)
            test_engine = create_engine("sqlite:///forensics.db")
            import core.database as database

            database.engine = test_engine
            SessionLocal.configure(bind=test_engine)
            try:
                return function(*args, **kwargs)
            finally:
                database.engine = engine
                SessionLocal.configure(bind=engine)
                test_engine.dispose()
                os.chdir(old)

    return isolated
