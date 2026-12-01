from dataclasses import dataclass, field
from pathlib import Path
import yara


@dataclass
class YaraHit:
    rule_name: str
    rule_namespace: str
    severity: str
    description: str
    matched_strings: list[str] = field(default_factory=list)


class YaraEngine:
    def __init__(self, rules_dir: str) -> None:
        self.rules_dir = Path(rules_dir)
        self._compiled: yara.Rules | None = None
        self.load_errors: list[str] = []
        self.rule_files: list[str] = []
        self.reload()

    def reload(self) -> None:
        self.load_errors = []
        self.rule_files = []
        if not self.rules_dir.exists():
            self._compiled = None
            return

        filepaths: dict[str, str] = {}
        for yar_file in sorted(self.rules_dir.glob("*.yar")):
            ns = yar_file.stem
            filepaths[ns] = str(yar_file)
            self.rule_files.append(yar_file.name)

        if not filepaths:
            self._compiled = None
            return

        try:
            self._compiled = yara.compile(filepaths=filepaths)
        except yara.Error as exc:
            self._compiled = None
            self.load_errors.append(str(exc))

    def scan(self, file_path: Path | None = None, data: bytes | None = None) -> list[YaraHit]:
        if self._compiled is None:
            return []
        if data is not None:
            matches = self._compiled.match(data=data, timeout=10)
        elif file_path is not None:
            matches = self._compiled.match(str(file_path), timeout=10)
        else:
            return []
        hits: list[YaraHit] = []
        for m in matches:
            meta = m.meta or {}
            severity = str(meta.get("severity", "MEDIUM")).upper()
            description = str(meta.get("description", f"Matched YARA rule {m.rule}"))
            matched_strs: list[str] = []
            for s in m.strings:
                matched_strs.append(s.identifier)
            hits.append(
                YaraHit(
                    rule_name=m.rule,
                    rule_namespace=m.namespace,
                    severity=severity,
                    description=description,
                    matched_strings=sorted(set(matched_strs)),
                )
            )
        return hits
