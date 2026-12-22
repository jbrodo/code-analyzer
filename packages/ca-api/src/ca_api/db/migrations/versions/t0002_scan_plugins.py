"""Plugin di ogni scansione, nome ed esito (ADR-0029, andamento). DDL esplicito e congelato.

Servono a segnalare un cambio di misura: uno strumento aggiunto, tolto o fallito muove i numeri
senza che il codice cambi. Le scansioni già ricevute restano con valore nullo.
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "t0002"
down_revision = "t0001"
branch_labels = None
depends_on = None


def _schema() -> str | None:
    # `ALTER TABLE` non passa dalla traduzione dello schema: si nomina quello del tenant
    return op.get_context().version_table_schema


def upgrade() -> None:
    op.add_column(
        "scans",
        sa.Column("plugins", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        schema=_schema(),
    )


def downgrade() -> None:
    op.drop_column("scans", "plugins", schema=_schema())
