import psycopg
from psycopg_pool import ConnectionPool
DSN = 'postgresql://tenantuser:tenantpass@127.0.0.1:5435/tenantdb'
pool = ConnectionPool(DSN, min_size=2, max_size=20)
try:
    c = pool.connection()
    cur = c.cursor()
    cur.execute("SELECT set_config('app.org_id', %s, TRUE)", ('3',))
    print('set_config ok')
    cur.execute("SELECT current_setting('app.org_id', TRUE)")
    print('current_setting =', cur.fetchone())
    cur.execute("INSERT INTO projects (org_id, title, created_by) VALUES (%s,%s,%s) RETURNING id", (3, 'Via Pool Test', 4))
    print('insert id =', cur.fetchone()[0])
    c.commit()
    print('commit ok')
except Exception as e:
    print('ERROR:', type(e).__name__, e)