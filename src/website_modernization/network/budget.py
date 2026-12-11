from collections.abc import Callable
from dataclasses import dataclass
from time import monotonic


@dataclass(frozen=True)
class Budget:
    deadline: float
    clock: Callable[[], float] = monotonic

    @classmethod
    def start(cls, seconds: float, clock: Callable[[], float] = monotonic) -> "Budget":
        return cls(clock() + seconds, clock)

    def remaining(self) -> float:
        return max(0.0, self.deadline - self.clock())

    def require_remaining(self) -> float:
        remaining = self.remaining()
        if not remaining:
            raise TimeoutError("Network execution budget exhausted.")
        return remaining

    def limit(self, seconds: float) -> "Budget":
        return Budget(min(self.deadline, self.clock() + seconds), self.clock)
