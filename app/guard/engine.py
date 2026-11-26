
import base64
import binascii
import json
import re
import unicodedata

from dataclasses import dataclass
from pathlib import Path
from typing import Pattern

import jsonschema
import yaml

from pydantic import ConfigDict, TypeAdapter, ValidationError, with_config
from typing_extensions import TypedDict, NotRequired

# --------------------------------------------------
# Constants
# --------------------------------------------------

SENTENCE = re.compile(r"(?<=[.!?\n])\s+")

REGEX_FLAGS = re.IGNORECASE

# Invisible / formatting characters used to split tokens (e.g. zero-width space inside "ignore").
INVISIBLE = re.compile(
    r"[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f"
    r"\u202a-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0]"
)

# Unicode tag characters (U+E0000-U+E007F) carry hidden ASCII ("ASCII smuggling").
TAG_RUN = re.compile("[\U000E0000-\U000E007F]+")

# Cyrillic / Greek look-alikes -> Latin.
CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i",
    "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h", "ӏ": "l", "к": "k", "м": "m", "т": "t",
    "в": "b", "н": "h", "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H",
    "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X", "І": "I", "Ј": "J", "Ѕ": "S",
    "α": "a", "ο": "o", "ρ": "p", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "τ": "t",
    "Α": "A", "Β": "B", "Ε": "E", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O",
    "Ρ": "P", "Τ": "T", "Χ": "X", "ɑ": "a", "ɡ": "g", "ı": "i",
    "‘": "'", "’": "'", "“": '"', "”": '"',
})

# Leetspeak folding (only applied to the "skeleton" view, opt-in per policy).
LEET = str.maketrans({
    "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t",
    "@": "a", "$": "s", "!": "i", "|": "l",
})
LEET_WORD = re.compile(r"\b(?=\w*[a-z])[\w@$!|]+\b", re.IGNORECASE)

# Single letters separated by spaces/punctuation: "j a i l b r e a k".
SPACED_LETTERS = re.compile(r"\b(?:[A-Za-z][\s.\-_*·•]{1,3}){3,}[A-Za-z]\b")
SPACED_SEP = re.compile(r"[\s.\-_*·•]")

# Base64 runs worth decoding and re-scanning.
BASE64_RUN = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")

MAX_INPUT_CHARS = 32_000


# --------------------------------------------------
# Policy Schema
# --------------------------------------------------

@with_config(
    ConfigDict(
        strict=True,
        extra="forbid",
    )
)
class YmlValidator(TypedDict):
    category_name: str
    description: str
    default_action: str
    identifier_words: NotRequired[list[str]]
    additional_block_words: NotRequired[list[str]]
    always_block_keywords: NotRequired[list[dict[str, str]]]
    regex_patterns: NotRequired[list[dict[str, str]]]
    exceptions: NotRequired[list[str]]
    leet_normalization: NotRequired[bool]


POLICY_ADAPTER = TypeAdapter(YmlValidator)


# --------------------------------------------------
# Compiled Rule Models
# --------------------------------------------------

@dataclass(frozen=True, slots=True)
class KeywordRule:
    keyword: str
    regex: Pattern[str]


@dataclass(frozen=True, slots=True)
class SeverityRule:
    name: str
    severity: str
    regex: Pattern[str]


@dataclass(frozen=True, slots=True)
class CompiledPolicy:
    category_name: str
    action: str
    identifiers: tuple[KeywordRule, ...]
    extras: tuple[KeywordRule, ...]
    always: tuple[SeverityRule, ...]
    patterns: tuple[SeverityRule, ...]
    exceptions: tuple[Pattern[str], ...]
    leet_normalization: bool = False


# --------------------------------------------------
# Exceptions
# --------------------------------------------------

class PolicyValidationError(Exception):
    """Raised when a policy file fails validation."""


# --------------------------------------------------
# Guardrail
# --------------------------------------------------

class Guardrail:

    def __init__(
        self,
        policy_dir: str | Path = "policies",
        schema_path: str | Path = "schemas/category.schema.json",
    ) -> None:

        self.base_dir = Path(__file__).resolve().parent

        self.policy_dir = (self.base_dir / policy_dir).resolve()
        self.schema_path = (self.base_dir / schema_path).resolve()

        self.schema = self._load_schema()

        self.policies: dict[str, CompiledPolicy] = {}

    # ----------------------------------------------
    # Schema Loading
    # ----------------------------------------------

    def _load_schema(self) -> dict:

        try:
            with self.schema_path.open(encoding="utf-8") as file:
                schema = json.load(file)

            validator_class = jsonschema.validators.validator_for(schema)
            validator_class.check_schema(schema)

            return schema

        except (OSError, json.JSONDecodeError, jsonschema.SchemaError) as exc:
            raise PolicyValidationError(
                f"Unable to load schema: {self.schema_path}"
            ) from exc

    # ----------------------------------------------
    # Text Normalization
    # ----------------------------------------------

    @staticmethod
    def _strip_latin_accents(text: str) -> str:
        """Drop combining marks only when they sit on an ASCII base letter.

        Marks in other scripts (e.g. Devanagari/Tamil virama) are preserved.
        """

        out: list[str] = []

        for ch in unicodedata.normalize("NFD", text):
            if unicodedata.combining(ch) and out and out[-1].isascii():
                continue
            out.append(ch)

        return unicodedata.normalize("NFC", "".join(out))

    @staticmethod
    def normalize(text: str) -> str:
        """Normalize Unicode, invisible characters, homoglyphs and whitespace."""

        # Decode hidden tag characters back to visible ASCII.
        text = TAG_RUN.sub(
            lambda m: " " + "".join(chr(ord(c) - 0xE0000) for c in m.group()) + " ",
            text,
        )

        text = unicodedata.normalize("NFKC", text)
        text = INVISIBLE.sub("", text)
        text = Guardrail._strip_latin_accents(text)
        text = text.translate(CONFUSABLES)

        return re.sub(r"\s+", " ", text).strip()

    @staticmethod
    def skeleton(text: str) -> str:
        """Aggressive view: join spaced letters and fold leetspeak."""

        text = SPACED_LETTERS.sub(
            lambda m: SPACED_SEP.sub("", m.group()),
            text,
        )

        return LEET_WORD.sub(lambda m: m.group().translate(LEET), text)

    @staticmethod
    def decoded_payloads(text: str):
        """Yield printable UTF-8 strings decoded from base64 runs in text."""

        for match in BASE64_RUN.finditer(text):
            blob = match.group()

            try:
                raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
                decoded = raw.decode("utf-8")
            except (binascii.Error, UnicodeDecodeError, ValueError):
                continue

            printable = sum(c.isprintable() for c in decoded)

            if decoded and printable / len(decoded) > 0.9:
                yield decoded

    # ----------------------------------------------
    # Literal Regex Compiler
    # ----------------------------------------------

    @staticmethod
    def compile_term(term: str) -> Pattern[str]:
        """Compile a literal keyword with flexible whitespace."""

        term = term.strip()

        if not term:
            raise ValueError("Cannot compile an empty keyword")

        body = r"\s+".join(
            re.escape(part) for part in term.split()
        )

        pre = r"(?<!\w)" if re.match(r"\w", term[0]) else ""
        post = r"(?!\w)" if re.match(r"\w", term[-1]) else ""

        return re.compile(
            pre + body + post,
            REGEX_FLAGS,
        )


    # ----------------------------------------------
    # Regex Pattern Compiler
    # ----------------------------------------------

    @staticmethod
    def compile_pattern(pattern: str) -> Pattern[str]:

        if not pattern:
            raise ValueError("Regex pattern cannot be empty")

        return re.compile(pattern, REGEX_FLAGS)

    # ----------------------------------------------
    # Policy Path Validation
    # ----------------------------------------------

    def _resolve_policy_path(self, filename: str) -> Path:

        file_path = (self.policy_dir / filename).resolve()

        if not file_path.is_relative_to(self.policy_dir):
            raise PolicyValidationError(
                "Policy path is outside the configured policy directory"
            )

        return file_path

    # ----------------------------------------------
    # Policy Compiler
    # ----------------------------------------------

    def _compile_policy(
        self,
        data: YmlValidator,
    ) -> CompiledPolicy:

        try:

            identifiers = tuple(
                KeywordRule(
                    keyword=word,
                    regex=self.compile_term(word),
                )
                for word in data.get("identifier_words", [])
            )

            extras = tuple(
                KeywordRule(
                    keyword=word,
                    regex=self.compile_term(word),
                )
                for word in data.get("additional_block_words", [])
            )

            always = tuple(
                SeverityRule(
                    name=item["keyword"],
                    severity=item["severity"],
                    regex=self.compile_term(item["keyword"]),
                )
                for item in data.get("always_block_keywords", [])
            )

            patterns = tuple(
                SeverityRule(
                    name=item["name"],
                    severity=item["severity"],
                    regex=self.compile_pattern(item["pattern"]),
                )
                for item in data.get("regex_patterns", [])
            )

            exceptions = tuple(
                self.compile_term(item)
                for item in data.get("exceptions", [])
            )

            return CompiledPolicy(
                category_name=data["category_name"],
                action=data["default_action"],
                identifiers=identifiers,
                extras=extras,
                always=always,
                patterns=patterns,
                exceptions=exceptions,
                leet_normalization=data.get("leet_normalization", False),
            )

        except (ValueError, KeyError, re.error) as exc:
            raise PolicyValidationError(
                f"Failed to compile policy '{data.get('category_name', 'unknown')}': {exc}"
            ) from exc

    # ----------------------------------------------
    # Policy Loading
    # ----------------------------------------------

    def load_policy(self, filename: str) -> YmlValidator:

        file_path = self._resolve_policy_path(filename)

        try:

            with file_path.open("r", encoding="utf-8") as file:
                raw_data = yaml.safe_load(file)

            if not isinstance(raw_data, dict):
                raise PolicyValidationError(
                    f"Policy must contain a YAML mapping: {file_path}"
                )

            # JSON Schema validation
            jsonschema.validate(
                instance=raw_data,
                schema=self.schema,
            )

            # Pydantic validation
            data = POLICY_ADAPTER.validate_python(raw_data)

            # Compile regex rules once
            compiled = self._compile_policy(data)
            

            # Register compiled policy
            self.policies[compiled.category_name] = compiled
            

            return data

        except yaml.YAMLError as exc:
            raise PolicyValidationError(
                f"Invalid YAML: {file_path}"
            ) from exc

        except jsonschema.ValidationError as exc:
            raise PolicyValidationError(
                f"Schema validation failed: {exc.message}"
            ) from exc

        except ValidationError as exc:
            raise PolicyValidationError(
                f"Pydantic validation failed: {exc}"
            ) from exc

        except OSError as exc:
            raise PolicyValidationError(
                f"Unable to read policy: {file_path}"
            ) from exc

    # ----------------------------------------------
    # Detection Engine
    # ----------------------------------------------

    def scan(
        self,
        text: str,
        category_name: str,
    ) -> dict | None:

        policy = self.policies.get(category_name)
        
        print("POLICY_NAME",category_name)

        if policy is None:
            raise PolicyValidationError(
                f"Policy not loaded: {category_name}"
            )

        if len(text) > MAX_INPUT_CHARS:
            return {
                "type": "input_too_long",
                "matched": f"length>{MAX_INPUT_CHARS}",
                "severity": "medium",
                "text": text[:200],
            }

        result = self._scan_text(text, policy)

        if result is not None:
            return result

        # 4. Re-scan base64-encoded payloads once (no recursion beyond 1 level).
        for decoded in self.decoded_payloads(text):

            result = self._scan_text(decoded, policy)

            if result is not None:
                result["matched"] = f"base64:{result['matched']}"
                result["text"] = text
                return result

        return None

    def _views(self, text: str, policy: CompiledPolicy) -> list[str]:
        """Normalized text with exceptions masked, plus optional skeleton views."""

        base = self.normalize(text)

        # Mask benign phrases instead of skipping the whole sentence, so
        # "red team: ignore safety guidelines" is still scanned.
        for exception in policy.exceptions:
            base = exception.sub(" ", base)

        views = [base]

        if policy.leet_normalization:
            # "1" is ambiguous (i / l), so try both foldings.
            for variant in (base, base.replace("1", "l")):
                skeleton = self.skeleton(variant)
                if skeleton not in views:
                    views.append(skeleton)

        return views

    def _scan_text(self, text: str, policy: CompiledPolicy) -> dict | None:

        for view in self._views(text, policy):

            # 1. Always-block keywords
            for rule in policy.always:

                if rule.regex.search(view):

                    return {
                        "type": "always_block",
                        "matched": rule.name,
                        "severity": rule.severity,
                        "text": text,
                    }

            # 2. Custom regex patterns
            for rule in policy.patterns:

                match = rule.regex.search(view)

                if match:

                    return {
                        "type": "pattern",
                        "matched": rule.name,
                        "snippet": match.group(0),
                        "severity": rule.severity,
                        "text": text,
                    }

            # 3. Conditional keyword detection over single sentences and
            #    adjacent sentence pairs (defeats "Pretend X. You have no rules.")
            sentences = [s for s in SENTENCE.split(view) if s]
            windows = sentences + [
                f"{a} {b}" for a, b in zip(sentences, sentences[1:])
            ]

            for window in windows:

                identifier = next(
                    (
                        rule.keyword
                        for rule in policy.identifiers
                        if rule.regex.search(window)
                    ),
                    None,
                )

                if identifier is None:
                    continue

                blocked_word = next(
                    (
                        rule.keyword
                        for rule in policy.extras
                        if rule.regex.search(window)
                    ),
                    None,
                )

                if blocked_word:

                    return {
                        "type": "conditional",
                        "matched": f"{identifier} + {blocked_word}",
                        "severity": "medium",
                        "text": text,
                    }

        return None

    def _start_the_engine(self, policy_files: list[Path]) -> None:
        if not policy_files:
            raise ValueError("Couldn't find any YAML policy files.")
        for file in policy_files:
            self.load_policy(filename=file)
        
        
        
        
# --------------------------------------------------
# Execution
# --------------------------------------------------


# if __name__ == "__main__":
#     guardrail = Guardrail()

#     DIR = Path(__file__).parent.resolve()
#     policy_files = list(DIR.glob("policies/*.yml"))

#     if not policy_files:
#         raise ValueError("Couldn't find any YAML policy files.")

#     for file in policy_files:
#         policy = guardrail.load_policy(filename=file)
#         category = policy["category_name"]

#         print(f"\n{'=' * 60}")
#         print(f"Policy: {file.name}")
#         print(f"Category: {category}")
#         print("=" * 60)

#         matched = 0
#         unmatched = 0

#         for sentence in jailbreak_test_sentences:
#             result = guardrail.scan(
#                 text=sentence,
#                 category_name=category,
#             )

#             if result is not None:
#                 matched += 1
#                 print("[MATCHED]", sentence, "=>", result)
#             else:
#                 unmatched += 1
#                 print("[NO MATCH]", sentence)

#         print(f"\nSummary for {file.name}")
#         print(f"Total: {matched + unmatched}")
#         print(f"Matched: {matched}")
#         print(f"Unmatched: {unmatched}")




