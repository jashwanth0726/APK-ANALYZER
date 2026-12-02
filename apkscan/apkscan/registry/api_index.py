"""Indexes over API signatures used by the matcher."""
from __future__ import annotations

from collections import defaultdict
from typing import Iterable

from .loader import ApiEntry


class ApiIndex:
    def __init__(self, entries: Iterable[ApiEntry]) -> None:
        self.by_id: dict[str, ApiEntry] = {}
        self.members: dict[tuple[str, str], list[ApiEntry]] = defaultdict(list)
        self.callbacks: dict[str, list[ApiEntry]] = defaultdict(list)
        self.class_refs: dict[str, list[ApiEntry]] = defaultdict(list)
        self.methods_by_class: dict[str, list[ApiEntry]] = defaultdict(list)
        for entry in entries:
            self.by_id[entry.api_id] = entry
            if entry.is_class_reference:
                self.class_refs[entry.class_descriptor].append(entry)
                continue
            if entry.member_type == "callback":
                self.callbacks[entry.member_name].append(entry)
                continue
            self.members[(entry.class_descriptor, entry.member_name)].append(entry)
            if entry.member_type == "method":
                self.methods_by_class[entry.class_descriptor].append(entry)

    def for_member(self, class_descriptor: str, member_name: str) -> list[ApiEntry]:
        return self.members.get((class_descriptor, member_name), [])

    def for_class_reference(self, class_descriptor: str) -> list[ApiEntry]:
        return self.class_refs.get(class_descriptor, [])

    def for_callback(self, member_name: str) -> list[ApiEntry]:
        return self.callbacks.get(member_name, [])

    def classes_with_callbacks(self) -> set[str]:
        return {api.class_descriptor for entries in self.callbacks.values() for api in entries}
