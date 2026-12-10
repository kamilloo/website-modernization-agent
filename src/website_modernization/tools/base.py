from typing import Protocol, TypeVar

RequestT = TypeVar("RequestT", contravariant=True)
ResultT = TypeVar("ResultT", covariant=True)


class Tool(Protocol[RequestT, ResultT]):
    def execute(self, request: RequestT) -> ResultT: ...
