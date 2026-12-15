from sqlalchemy import inspect
def test_database_initialization(db):assert "events" in inspect(db.engine).get_table_names()
