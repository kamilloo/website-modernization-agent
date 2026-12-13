"""Pinned catalogue identity and shared confidence semantics."""

from hashlib import sha256
from importlib.resources import files
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import Field, model_validator

from ._json import strict_json
from .web import WebModel

type Category = Literal[
    "cms", "builder", "ecommerce", "framework", "static_generator", "language", "cdn", "feature"
]
type Confidence = Literal["high", "medium", "low"]
type RuleID = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,63}$")]
type Version = Annotated[str, Field(pattern=r"^[0-9]{1,6}(?:\.[0-9]{1,6}){0,3}$")]


SIGNATURE_SHA256 = "1205cf4c8ee0401ef2c431c382d79bf097a1e95b4972467f38a306e323f4a304"
type RuleKind = Literal[
    "generator",
    "path",
    "host",
    "attribute",
    "attribute-prefix",
    "version-attribute",
    "extension",
    "tag",
    "script-id",
]
type Family = Literal["generator", "resource", "markup", "navigation", "bootstrap"]
type Rule = tuple[RuleID, RuleID, str, Category, RuleKind, str, Confidence, Family]


class Catalogue(WebModel):
    version: Literal["1.1"]
    license: Literal["MIT"]
    provenance: Literal["original-project-rules"]
    rules: tuple[Rule, ...] = Field(min_length=1, max_length=128)

    @model_validator(mode="after")
    def unique_rules(self) -> Self:
        if len({rule[0] for rule in self.rules}) != len(self.rules):
            raise ValueError("Duplicate signature identity.")
        return self


def load_catalogue(expected_hash: str = SIGNATURE_SHA256) -> Catalogue:
    with (
        files("website_modernization.tools")
        .joinpath("technology_signatures.json")
        .open("rb") as stream
    ):
        raw = stream.read(16 * 1024)
    if sha256(raw).hexdigest() != expected_hash:
        raise ValueError("Signature catalogue integrity check failed.")
    return Catalogue.model_validate(strict_json(raw, max_nodes=1024, max_string=128))


def confidence_for(matches: list[tuple[UUID, int, Rule]], versions: tuple[str, ...]) -> Confidence:
    levels: dict[Confidence, int] = {"low": 0, "medium": 1, "high": 2}
    confidence = max((rule[6] for _, _, rule in matches), key=levels.__getitem__)
    medium = [
        (artifact, ordinal, rule[7]) for artifact, ordinal, rule in matches if rule[6] == "medium"
    ]
    if any(
        artifact == other_artifact and family != other_family and ordinal != other_ordinal
        for artifact, ordinal, family in medium
        for other_artifact, other_ordinal, other_family in medium
    ):
        confidence = "high"
    return "medium" if confidence == "high" and len(versions) > 1 else confidence
