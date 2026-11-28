"""Store optional middle initial without modifying existing last names."""
from alembic import op
import sqlalchemy as sa
revision = "20261126_07"
down_revision = "20261126_06"
branch_labels = None
depends_on = None

def upgrade():
    op.add_column("users", sa.Column("middle_initial", sa.String(1), nullable=True))

def downgrade():
    op.drop_column("users", "middle_initial")
