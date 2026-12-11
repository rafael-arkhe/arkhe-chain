"""Provision and verify the local persistent runtime (Docker or Podman).
All generated secrets stay under ignored ops/local; application DB roles have no admin powers.
"""
import argparse, json, os, re, secrets, shutil, subprocess, sys, time, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SQL = ROOT / 'storage/sql'
LABEL = 'io.arkhe.environment'
DB = 'arkhe-live-postgres'
KAFKA = 'arkhe-live-kafka'
APP = 'arkhe-live-runtime'
IMAGE = 'localhost/arkhe-runtime:dev'
PGVECTOR_IMAGE = 'docker.io/pgvector/pgvector:pg16'
KAFKA_IMAGE = 'docker.io/apache/kafka:3.9.1'
KAFKA_HOST_PORT = '59092'
CREDENTIAL_KEYS = (
    'admin_password',
    'runtime_password',
    'token',
    'aws_writer_password',
    'azure_writer_password',
)


def run(args, **kw):
    return subprocess.run([str(x) for x in args], check=True, **kw)


def wait_ready(engine):
    for _ in range(60):
        # The image entrypoint starts a temporary Unix-socket-only server while
        # initializing. TCP readiness identifies the final published server.
        p = subprocess.run(
            engine + ['exec', DB, 'pg_isready', '-h', '127.0.0.1', '-U', 'postgres', '-d', 'arkhe'],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if p.returncode == 0:
            return
        time.sleep(1)
    raise RuntimeError('PostgreSQL did not become ready')


def wait_kafka_ready(engine):
    for _ in range(60):
        p = subprocess.run(
            engine + ['exec', KAFKA, '/opt/kafka/bin/kafka-topics.sh', '--bootstrap-server', 'localhost:9092', '--list'],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if p.returncode == 0:
            return
        time.sleep(1)
    raise RuntimeError('Kafka did not become ready')


def create_kafka_topics(engine, topics):
    for topic in topics:
        run(
            engine
            + [
                'exec',
                KAFKA,
                '/opt/kafka/bin/kafka-topics.sh',
                '--bootstrap-server',
                'localhost:9092',
                '--create',
                '--if-not-exists',
                '--topic',
                topic,
                '--partitions',
                '1',
                '--replication-factor',
                '1',
            ]
        )


def inspect(engine, name):
    p = subprocess.run(engine + ['container', 'inspect', name], capture_output=True, text=True)
    if p.returncode:
        return None
    data = json.loads(p.stdout)[0]
    if data['Config'].get('Labels', {}).get(LABEL) != 'live-v1':
        raise RuntimeError('Refusing to modify an unrelated container: ' + name)
    return data


def ensure_kafka(engine):
    if not inspect(engine, KAFKA):
        run(
            engine
            + [
                'run',
                '-d',
                '--name',
                KAFKA,
                '--label',
                LABEL + '=live-v1',
                '--network',
                'arkhe-live',
                '--network-alias',
                'kafka',
                '-p',
                f'127.0.0.1:{KAFKA_HOST_PORT}:9094',
                '-e',
                'KAFKA_NODE_ID=1',
                '-e',
                'KAFKA_PROCESS_ROLES=broker,controller',
                '-e',
                'KAFKA_LISTENERS=INTERNAL://:9092,CONTROLLER://:9093,EXTERNAL://:9094',
                '-e',
                f'KAFKA_ADVERTISED_LISTENERS=INTERNAL://kafka:9092,EXTERNAL://127.0.0.1:{KAFKA_HOST_PORT}',
                '-e',
                'KAFKA_LISTENER_SECURITY_PROTOCOL_MAP=INTERNAL:PLAINTEXT,CONTROLLER:PLAINTEXT,EXTERNAL:PLAINTEXT',
                '-e',
                'KAFKA_CONTROLLER_LISTENER_NAMES=CONTROLLER',
                '-e',
                'KAFKA_INTER_BROKER_LISTENER_NAME=INTERNAL',
                '-e',
                'KAFKA_CONTROLLER_QUORUM_VOTERS=1@kafka:9093',
                '-e',
                'KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR=1',
                '-e',
                'KAFKA_TRANSACTION_STATE_LOG_REPLICATION_FACTOR=1',
                '-e',
                'KAFKA_TRANSACTION_STATE_LOG_MIN_ISR=1',
                '-e',
                'KAFKA_AUTO_CREATE_TOPICS_ENABLE=false',
                KAFKA_IMAGE,
            ]
        )
    elif not inspect(engine, KAFKA)['State']['Running']:
        run(engine + ['start', KAFKA])
    wait_kafka_ready(engine)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['up', 'verify', 'down', 'status'])
    parser.add_argument('--engine', default='podman', choices=['podman', 'docker'])
    parser.add_argument('--connection', default='arkhe-runtime')
    args = parser.parse_args()
    engine = [args.engine] + (['--connection', args.connection] if args.engine == 'podman' else [])
    if args.action == 'status':
        run(engine + ['ps', '-a', '--filter', 'label=' + LABEL + '=live-v1'])
        return
    if args.action == 'down':
        for name in [APP, KAFKA, DB]:
            if inspect(engine, name):
                run(engine + ['stop', name])
        print('Stopped application, Kafka, and PostgreSQL; data volume preserved')
        return
    config_path = ROOT / 'ops/local/live.json'
    if config_path.exists():
        cfg = json.loads(config_path.read_text())
        updated = False
        for key in CREDENTIAL_KEYS:
            if key not in cfg:
                cfg[key] = secrets.token_hex(32)
                updated = True
        if updated:
            config_path.write_text(json.dumps(cfg, indent=2) + '\n')
            if os.name != 'nt':
                config_path.chmod(0o600)
    else:
        if args.action == 'verify':
            raise RuntimeError('Run up before verify')
        config_path.parent.mkdir(parents=True, exist_ok=True)
        cfg = {k: secrets.token_hex(32) for k in CREDENTIAL_KEYS}
        config_path.write_text(json.dumps(cfg, indent=2) + '\n')
        if os.name != 'nt':
            config_path.chmod(0o600)
    if not all(re.fullmatch('[a-f0-9]{64}', cfg[k]) for k in CREDENTIAL_KEYS):
        raise RuntimeError('Invalid local credential file')

    app_url = 'postgresql://arkhe_live:' + cfg['runtime_password'] + '@127.0.0.1:55432/arkhe'
    admin_url = 'postgresql://postgres:' + cfg['admin_password'] + '@127.0.0.1:55432/arkhe'
    aws_url = 'postgresql://aws_writer:' + cfg['aws_writer_password'] + '@127.0.0.1:55432/arkhe'
    azure_url = 'postgresql://azure_writer:' + cfg['azure_writer_password'] + '@127.0.0.1:55432/arkhe'
    memo_binary = ROOT / 'target/debug/examples' / ('memo_persistence.exe' if os.name == 'nt' else 'memo_persistence')

    if args.action == 'up':
        for command in [
            [sys.executable, 'scripts/check_architecture.py'],
            ['cargo', 'check', '--workspace', '--locked'],
            ['cargo', 'test', '--workspace', '--locked'],
            ['cargo', 'nextest', 'run', '--workspace', '--locked'],
            [sys.executable, 'scripts/cognition_conformance.py'],
        ]:
            run(command, cwd=ROOT)
        # The existing shared migration helpers are used from Rust; no ORM-created schema.
        if subprocess.run(engine + ['network', 'inspect', 'arkhe-live'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode:
            run(engine + ['network', 'create', '--label', LABEL + '=live-v1', 'arkhe-live'])
        if not inspect(engine, DB):
            run(engine + ['volume', 'create', '--label', LABEL + '=live-v1', 'arkhe-live-pgdata'])
            run(
                engine
                + [
                    'run',
                    '-d',
                    '--name',
                    DB,
                    '--label',
                    LABEL + '=live-v1',
                    '--network',
                    'arkhe-live',
                    '--network-alias',
                    'postgres',
                    '-p',
                    '127.0.0.1:55432:5432',
                    '-v',
                    'arkhe-live-pgdata:/var/lib/postgresql/data',
                    '-e',
                    'POSTGRES_PASSWORD',
                    '-e',
                    'POSTGRES_DB=arkhe',
                    PGVECTOR_IMAGE,
                ],
                env={**os.environ, 'POSTGRES_PASSWORD': cfg['admin_password']},
            )
        elif not inspect(engine, DB)['State']['Running']:
            run(engine + ['start', DB])
        wait_ready(engine)
        ensure_kafka(engine)
        run(['cargo', 'build', '-p', 'arkhe-runtime', '--locked'], cwd=ROOT)
        run(['cargo', 'build', '-p', 'arkhe-wormgraph', '--example', 'memo_persistence', '--locked'], cwd=ROOT)
        binary = ROOT / 'target/debug' / ('arkhe-runtime.exe' if os.name == 'nt' else 'arkhe-runtime')
        run([binary, 'migrate'], env={**os.environ, 'DATABASE_URL': admin_url})
        audit_env = {**os.environ, 'DATABASE_URL': admin_url, 'CARGO_TARGET_DIR': str(ROOT / 'target')}
        for audit in ['checksum-verify', 'rls-audit', 'append-only-audit']:
            run(['cargo', 'run', '--locked', '-p', 'arkhe-sql-migrate', '--', audit], cwd=SQL, env=audit_env)
        # Passwords are random hex, validated above; SQL is sent on stdin, never command lines.
        provision = (
            "CREATE EXTENSION IF NOT EXISTS vector;\n"
            "DO $$ BEGIN "
            "IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='arkhe_live') THEN "
            "CREATE ROLE arkhe_live LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE INHERIT PASSWORD '" + cfg['runtime_password'] + "'; "
            "ELSE ALTER ROLE arkhe_live PASSWORD '" + cfg['runtime_password'] + "'; END IF; "
            "IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='aws_writer') THEN "
            "CREATE ROLE aws_writer LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD '" + cfg['aws_writer_password'] + "'; "
            "ELSE ALTER ROLE aws_writer PASSWORD '" + cfg['aws_writer_password'] + "'; END IF; "
            "IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='azure_writer') THEN "
            "CREATE ROLE azure_writer LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD '" + cfg['azure_writer_password'] + "'; "
            "ELSE ALTER ROLE azure_writer PASSWORD '" + cfg['azure_writer_password'] + "'; END IF; "
            "END $$;\n"
            "GRANT arkhe_append,arkhe_read,arkhe_operations TO arkhe_live;\n"
            "GRANT CREATE ON DATABASE arkhe TO arkhe_live;\n"
            "GRANT arkhe_append,arkhe_read TO aws_writer,azure_writer;\n"
        )
        run(engine + ['exec', '-i', DB, 'psql', '-X', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', 'arkhe'], input=provision.encode())
        # Apply the real security suite in an independent fresh DB; persistent application data is untouched.
        command = [sys.executable, 'scripts/postgres_conformance.py', '--engine', args.engine, '--container', DB]
        if args.engine == 'podman':
            command += ['--connection', args.connection]
        run(command, cwd=ROOT)
    else:
        ensure_kafka(engine)
        if not memo_binary.is_file():
            run(['cargo', 'build', '-p', 'arkhe-wormgraph', '--example', 'memo_persistence', '--locked'], cwd=ROOT)

    topic_suffix = uuid.uuid4().hex[:12]
    kafka_test_topic = f'arkhe.ask.test.{topic_suffix}'
    kafka_trace_topic = f'arkhe.ask.trace.{topic_suffix}'
    kafka_crash_topic = f'arkhe.ask.crash.{topic_suffix}'
    create_kafka_topics(engine, [kafka_test_topic, kafka_trace_topic, kafka_crash_topic])

    env = {
        **os.environ,
        'DATABASE_URL': app_url,
        'ARKHE_TEST_DATABASE_URL': app_url,
        'ARKHE_TEST_ADMIN_DATABASE_URL': admin_url,
        'ARKHE_TEST_RUNTIME_DATABASE_URL': app_url,
        'ARKHE_MEMO_DATABASE_URL': app_url,
        'ARKHE_MEMO_TEST_ADMIN_URL': admin_url,
        'ARKHE_MEMO_EXAMPLE_BINARY': str(memo_binary),
        'ARKHE_TEST_FENCE_ADMIN_URL': admin_url,
        'ARKHE_TEST_FENCE_AWS_URL': aws_url,
        'ARKHE_TEST_FENCE_AZURE_URL': azure_url,
        'KAFKA_BROKERS': f'127.0.0.1:{KAFKA_HOST_PORT}',
        'KAFKA_TEST_TOPIC': kafka_test_topic,
        'KAFKA_TRACE_TEST_TOPIC': kafka_trace_topic,
        'KAFKA_CRASH_TEST_TOPIC': kafka_crash_topic,
    }
    try:
        run(
            [
                'cargo',
                'nextest',
                'run',
                '--profile',
                'ci-postgres-full',
                '--workspace',
                '--features',
                'arkhe-runtime/postgres-integration,arkhe-bugbounty/postgres-integration,arkhe-sql/postgres-integration',
                '--run-ignored',
                'all',
                '--locked',
            ],
            cwd=ROOT,
            env=env,
        )
    finally:
        evidence_dir = os.environ.get('ARKHE_EVIDENCE_DIR')
        junit_src = ROOT / 'target/nextest/ci-postgres-full/junit-ci-postgres-full.xml'
        if evidence_dir and junit_src.is_file():
            dest_dir = (ROOT / evidence_dir).resolve()
            if dest_dir.is_relative_to(ROOT):
                dest_dir.mkdir(parents=True, exist_ok=True)
                shutil.copy2(junit_src, dest_dir / 'nextest-ci-postgres-full.xml')

    if args.action == 'up':
        run(engine + ['build', '-t', IMAGE, '-f', ROOT / 'ops/runtime/Dockerfile', ROOT])
        if inspect(engine, APP):
            run(engine + ['stop', APP])
            run(engine + ['rm', APP])
        service_env = {
            **os.environ,
            'DATABASE_URL': 'postgresql://arkhe_live:' + cfg['runtime_password'] + '@postgres:5432/arkhe',
            'ARKHE_API_TOKEN': cfg['token'],
            'ARKHE_ACTOR': 'local-operator',
            'ARKHE_TENANT_ID': 'local',
            'ARKHE_LISTEN': '0.0.0.0:8080',
        }
        run(
            engine
            + [
                'run',
                '-d',
                '--name',
                APP,
                '--label',
                LABEL + '=live-v1',
                '--network',
                'arkhe-live',
                '-p',
                '127.0.0.1:8788:8080',
            ]
            + sum((['-e', k] for k in ['DATABASE_URL', 'ARKHE_API_TOKEN', 'ARKHE_ACTOR', 'ARKHE_TENANT_ID', 'ARKHE_LISTEN']), [])
            + [IMAGE],
            env=service_env,
        )
    command = [sys.executable, 'scripts/live_http_conformance.py', '--engine', args.engine]
    if args.engine == 'podman':
        command += ['--connection', args.connection]
    run(command, cwd=ROOT)
    print('PASS persistent live runtime: http://127.0.0.1:8788 (credentials in ops/local/live.json)')


if __name__ == '__main__':
    main()
