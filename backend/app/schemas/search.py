from pydantic import BaseModel


class SearchHit(BaseModel):
    category: str
    id: str
    title: str
    subtitle: str | None = None
    source: str | None = None      # addresses: the kind of source as a code (the interface translates it); no other category sets it
    href: str
