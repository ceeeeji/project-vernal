"""Read-only local schema check. No rows, connection URLs, SQL values or exception text."""
from alembic.migration import MigrationContext
from sqlalchemy import inspect, text
from sqlalchemy.exc import SQLAlchemyError
from app.database import get_engine
from app.models import Base

EXPECTED = '20261126_05'

def main():
    try:
        with get_engine().connect() as conn:
            with conn.begin():
                conn.execute(text('SET TRANSACTION READ ONLY'))
                schema = conn.scalar(text('SELECT current_schema()'))
                print('Database:', conn.scalar(text('SELECT current_database()')))
                print('Schema:', schema)
                heads = MigrationContext.configure(conn).get_current_heads()
                print('Applied revision:', ', '.join(heads) or '(none)')
                print('Expected revision:', EXPECTED)
                inspector = inspect(conn)
                tables = set(inspector.get_table_names(schema=schema))
                differences = 0
                for table in Base.metadata.sorted_tables:
                    name = table.name
                    if name not in tables:
                        print('MISSING TABLE:', name)
                        differences += 1
                        continue
                    print('\nTABLE:', name)
                    actual = {c['name']: c for c in inspector.get_columns(name, schema=schema)}
                    expected = {c.name: c for c in table.columns}
                    for col in sorted(set(actual)-set(expected)):
                        print('  EXTRA COLUMN:', col); differences += 1
                    for col in sorted(set(expected)-set(actual)):
                        print('  MISSING COLUMN:', col); differences += 1
                    for col in sorted(set(expected)&set(actual)):
                        a, e = actual[col], expected[col]
                        at = a['type'].compile(dialect=conn.dialect).upper()
                        et = e.type.compile(dialect=conn.dialect).upper()
                        if (at, a['nullable']) != (et, e.nullable):
                            print(f'  COLUMN MISMATCH: {col}: actual={at}, nullable={a["nullable"]}; expected={et}, nullable={e.nullable}')
                            differences += 1
                    pk = inspector.get_pk_constraint(name, schema=schema)
                    actual_pk = tuple(pk.get('constrained_columns') or ())
                    expected_pk = tuple(c.name for c in table.primary_key.columns)
                    if actual_pk != expected_pk:
                        print('  PRIMARY KEY MISMATCH:', actual_pk, 'expected:', expected_pk); differences += 1
                    actual_fks = set()
                    for fk in inspector.get_foreign_keys(name, schema=schema):
                        key = (tuple(fk['constrained_columns']), fk['referred_table'], tuple(fk['referred_columns']), (fk.get('options') or {}).get('ondelete', 'NO ACTION'))
                        actual_fks.add(key)
                        print('  FK:', fk['name'], key)
                    expected_fks = {(tuple(c.name for c in fk.columns), fk.elements[0].column.table.name, tuple(el.column.name for el in fk.elements), fk.ondelete or 'NO ACTION') for fk in table.foreign_key_constraints}
                    if actual_fks != expected_fks:
                        print('  FOREIGN KEY MISMATCH: missing=', expected_fks-actual_fks, 'extra=', actual_fks-expected_fks); differences += 1
                    for ck in inspector.get_check_constraints(name, schema=schema):
                        print('  CHECK:', ck['name'])
                    for uq in inspector.get_unique_constraints(name, schema=schema):
                        print('  UNIQUE:', uq['name'], tuple(uq['column_names']))
                    if name == 'users':
                        indexes = {ix['name']: ix for ix in inspector.get_indexes(name, schema=schema)}
                        for index in ('ux_users_username_ci', 'ux_users_email_ci'):
                            ix = indexes.get(index)
                            print('  UNIQUE INDEX:', index, 'present=' + str(bool(ix and ix.get('unique'))))
                            if not ix or not ix.get('unique'):
                                differences += 1
                trigger = conn.scalar(text("""
                    SELECT EXISTS (SELECT 1 FROM pg_trigger t
                    JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace
                    WHERE n.nspname=:schema AND c.relname='activity_logs'
                    AND t.tgname='vernal_activity_log_immutable' AND t.tgenabled IN ('O','A'))
                    """), {'schema':schema})
                print('Append-only activity trigger enabled:', bool(trigger))
                if not trigger: differences += 1
                print('\nColumn/PK/FK/required-index/trigger-presence differences:', differences)
                print('Revision matches:', heads == (EXPECTED,))
                print('Read-only check complete. CHECK/UNIQUE names listed; expressions, defaults, triggers and other indexes not fully compared.')
                print('\nPostgreSQL logging settings (no row values):')
                for setting in ('log_error_verbosity', 'log_parameter_max_length_on_error', 'log_parameter_max_length', 'log_statement'):
                    print(setting + ':', conn.scalar(text('SELECT current_setting(:setting)'), {'setting': setting}))
    except Exception as exc:
        original = getattr(exc, 'orig', None)
        print('Schema check failed:', type(exc).__name__, 'SQLSTATE:', getattr(original, 'sqlstate', None) or 'unknown')
        return 1
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
