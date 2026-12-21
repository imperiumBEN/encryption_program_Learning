"""Safe filesystem reading and writing service for Apsogos."""

from pathlib import Path

from apsogos.core.exceptions import FileOperationError


class FileHandler:
    """Read and write plaintext or armored ciphertext files safely."""

    DEFAULT_OUTPUT_DIR = Path.home() / ".apsogos" / "output"

    def __init__(self, output_dir: Path | None = None) -> None:
        """Initialize the handler with an optional dedicated output directory."""
        self.output_dir = (
            Path(output_dir).expanduser()
            if output_dir is not None
            else self.DEFAULT_OUTPUT_DIR
        )

    def _resolve_write_path(self, file_path: str | Path) -> Path:
        """Resolve bare filenames into output_dir while respecting explicit paths."""
        raw_path = Path(file_path)
        if raw_path.is_absolute() or str(file_path).startswith("~"):
            return raw_path.expanduser()
        return self.output_dir / raw_path

    def read_text(self, path: str | Path) -> str:
        """Read UTF-8 text from an existing file, returns a str(the file)."""
        candidate = Path(path).expanduser()
        if not candidate.exists() and not Path(path).is_absolute():
            fallback = self.output_dir / path
            if fallback.exists():
                candidate = fallback

        if not candidate.exists():
            raise FileOperationError(candidate, "File path does not exist.")
        if not candidate.is_file():
            raise FileOperationError(candidate, "The path is not a regular file.")

        try:
            return candidate.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise FileOperationError(candidate, str(exc)) from exc

    def write_text(
        self, file_path: str | Path, content: str, overwrite: bool = False
    ) -> Path:
        """Write UTF-8 text to disk safely, creating parent folders if needed, creates a new txt file."""
        target = self._resolve_write_path(file_path)

        if target.exists() and target.is_dir():
            raise FileOperationError(target, "Target path is a directory.")
        if target.exists() and not overwrite:
            raise FileOperationError(
                target, "File already exists and overwrite is disabled."
            )

        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
            return self._resolve_write_path(target)
        except (OSError, UnicodeEncodeError) as exc:
            raise FileOperationError(target, str(exc)) from exc
