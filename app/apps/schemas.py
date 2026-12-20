from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from app.jobs.types import (
    Command,
    ComposeService,
    Cpus,
    DataPath,
    GitRef,
    GitUrl,
    HealthPath,
    HostPort,
    ImageRef,
    Memory,
    Port,
    RelPath,
    Runtime,
    Since,
    Worker,
    WorkerName,
)


class EnvItem(BaseModel):
    key: Annotated[str, StringConstraints(max_length=128)]
    # None keeps the stored value (secrets are never sent back to the browser)
    value: Annotated[str, StringConstraints(max_length=8192)] | None = None
    secret: bool = False


class GitSourceIn(BaseModel):
    type: Literal["git"]
    url: GitUrl | None = None
    branch: GitRef = "main"
    # A repository picked from the connected GitHub App (url then optional).
    installation_id: Annotated[int, Field(gt=0)] | None = None
    repo_id: Annotated[int, Field(gt=0)] | None = None


class ImageSourceIn(BaseModel):
    type: Literal["image"]
    image: ImageRef


PreviewDomain = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        to_lower=True,
        max_length=200,
        pattern=r"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$",
    ),
]
IgnoreText = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=2, max_length=200)
]


class AppCreate(BaseModel):
    name: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=1, max_length=40)
    ]
    server_id: Annotated[str, StringConstraints(max_length=32)]
    source: GitSourceIn | ImageSourceIn = Field(discriminator="type")
    # docker: a container (Dockerfile, detected stack or image).
    # systemd: a native Node.js/Python release run by systemd.
    # compose: the repository's compose file (constrained).
    runtime: Runtime = "docker"
    compose_file: RelPath | None = None
    compose_service: ComposeService | None = None
    dockerfile: RelPath = "Dockerfile"
    build_context: RelPath = "."
    build_command: Command | None = None
    start_command: Command | None = None
    release_command: Command | None = None
    container_port: Port
    host_port: HostPort | None = None
    health_path: HealthPath = "/"
    health_timeout_seconds: Annotated[int, Field(ge=5, le=600)] = 60
    cpu_limit: Cpus | None = None
    memory_limit: Memory | None = None
    data_path: DataPath | None = None
    private_port: bool = False
    env: Annotated[list[EnvItem], Field(max_length=100)] = []
    # Docker apps: queue workers, the scheduler... beside the web process.
    workers: Annotated[list[Worker], Field(max_length=10)] = []
    deploy: bool = True
    # Deploy on every push to the branch (GitHub-linked apps only).
    auto_deploy: bool = True


class AppUpdate(BaseModel):
    branch: GitRef | None = None
    image: ImageRef | None = None
    dockerfile: RelPath | None = None
    build_context: RelPath | None = None
    build_command: Command | None = None
    start_command: Command | None = None
    release_command: Command | None = None
    compose_file: RelPath | None = None
    compose_service: ComposeService | None = None
    container_port: Port | None = None
    host_port: HostPort | None = None
    health_path: HealthPath | None = None
    health_timeout_seconds: Annotated[int, Field(ge=5, le=600)] | None = None
    cpu_limit: Cpus | None = None
    memory_limit: Memory | None = None
    # "" clears it (the volume and its files stay on the server).
    data_path: DataPath | Literal[""] | None = None
    private_port: bool | None = None
    # Error lines containing any of these aren't counted (App logging errors).
    error_ignore: Annotated[list[IgnoreText], Field(max_length=20)] | None = None
    workers: Annotated[list[Worker], Field(max_length=10)] | None = None
    # Previews: pr-<n>.<preview_domain>; "" turns previews off.
    preview_domain: PreviewDomain | Literal[""] | None = None
    preview_env: Annotated[list[EnvItem], Field(max_length=50)] | None = None
    env: Annotated[list[EnvItem], Field(max_length=100)] | None = None
    auto_deploy: bool | None = None


class DeployRequest(BaseModel):
    # A branch, tag or commit for Git apps; an image reference for image apps.
    ref: GitRef | ImageRef | None = None


class LogsRequest(BaseModel):
    lines: Annotated[int, Field(ge=1, le=1000)] = 200
    # Only lines after this timestamp (for following); RFC 3339, UTC.
    since: Since | None = None
    worker: WorkerName | None = None  # a worker's output instead of the app's


class LogLine(BaseModel):
    t: str  # timestamp
    s: Literal["out", "err"]
    m: str


class LogsOut(BaseModel):
    status: str  # job status: queued | running | succeeded | failed | expired
    error: str | None
    state: str | None  # container state: running, exited, restarting, missing
    started_at: str | None
    restarts: int
    lines: list[LogLine]


class EnvOut(BaseModel):
    key: str
    secret: bool
    value: str | None


class DeploymentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    application_id: str
    server_id: str
    job_id: str | None
    status: Literal["queued", "running", "succeeded", "failed", "canceled"]
    trigger: str
    requested_ref: str | None
    commit_sha: str | None
    commit_message: str | None
    image_ref: str | None
    rollback_of: str | None
    error: str | None
    created_by: str
    created_at: datetime
    finished_at: datetime | None
    app_name: str | None = None
    is_current: bool = False


class DeploymentDetail(DeploymentOut):
    spec: dict[str, Any]
    output: str | None
    events: list[dict[str, Any]]


class AppOut(BaseModel):
    id: str
    name: str
    server_id: str
    server_name: str | None
    runtime: str
    source_type: Literal["git", "image"]
    repo_url: str | None
    github_repo: str | None
    auto_deploy: bool
    branch: str | None
    image: str | None
    dockerfile: str
    build_context: str
    build_command: str | None
    start_command: str | None
    release_command: str | None = None
    compose_file: str | None
    compose_service: str | None
    container_port: int
    host_port: int
    health_path: str
    health_timeout_seconds: int
    cpu_limit: str | None
    memory_limit: str | None
    data_path: str | None
    private_port: bool = False
    error_ignore: list[str] = []
    workers: list[dict[str, str]] = []
    build_plan: str | None = None
    preview_domain: str | None = None
    preview_env: list[EnvOut] = []
    preview_of: str | None = None
    preview_pr: int | None = None
    previews: list[dict[str, Any]] = []
    env: list[EnvOut]
    current_deployment: DeploymentOut | None
    latest_deployment: DeploymentOut | None
    created_at: datetime
