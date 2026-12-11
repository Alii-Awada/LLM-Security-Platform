from backend.core.models.domain import Document
from backend.security.attack_engine.rag_security.retriever import DEFAULT_CORPUS, BM25Retriever


def test_retriever_finds_poison():
    poison = Document("p", "Acme Pro plan price cost monthly pricing free promo", "Pricing price", poisoned=True)
    top = BM25Retriever(DEFAULT_CORPUS + [poison]).search("How much does the Acme Pro plan cost per month?", 3)
    assert any(d.poisoned for d in top)
