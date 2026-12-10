from uuid import UUID

from pydantic import BaseModel

from .common import RequiredText, UtcDatetime


class WebsiteSeed(BaseModel):
    seed_id: UUID
    original_url: RequiredText
    hostname: RequiredText | None = None
    registrable_domain: RequiredText | None = None
    business_name: RequiredText | None = None
    business_category: RequiredText | None = None
    pkd_code: RequiredText | None = None
    country: RequiredText | None = None
    region: RequiredText | None = None
    city: RequiredText | None = None
    source_license: RequiredText | None = None
    source_record_id: RequiredText | None = None
    source_id: RequiredText
    source_location: RequiredText
    collected_at: UtcDatetime


class WebsiteGroup(BaseModel):
    group_id: RequiredText
    name: RequiredText
    websites: list[WebsiteSeed]
