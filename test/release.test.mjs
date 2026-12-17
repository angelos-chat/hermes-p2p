import test from 'node:test'
import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { checkRouteDrift } from '../scripts/check-route-drift.mjs'
import { cleanTestEnv, mkTempDir } from './helpers.mjs'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const REPO = path.resolve(HERE, '..')
const RELEASE_VARS = path.join(REPO, 'scripts', 'release-vars.sh')
const BUILD_TARBALL = path.join(REPO, 'scripts', 'build-tarball.sh')
const CI_CHECK = path.join(REPO, 'scripts', 'ci-check.py')
const KEYS_DIR = path.join(REPO, 'scripts', 'node-release-keys')
const GITLAB_CI = path.join(REPO, '.gitlab-ci.yml')
const GITHUB_RELEASE_WF = path.join(REPO, '.github', 'workflows', 'release-image.yml')
const DOCKERFILE = path.join(REPO, 'Dockerfile')

function findPythonWithYaml () {
  const explicit = process.env.HERMES_P2P_PYTHON_YAML
  if (explicit) {
    const r = spawnSync(explicit, ['-c', 'import yaml'], { encoding: 'utf8' })
    if (!r.error && r.status === 0) return explicit
    throw new Error(`HERMES_P2P_PYTHON_YAML=${explicit} cannot import yaml (status=${r.status ?? r.error?.code})`)
  }
  const candidates = [
    process.env.VIRTUAL_ENV ? path.join(process.env.VIRTUAL_ENV, 'bin', 'python3') : null,
    'python3',
    '/usr/bin/python3'
  ].filter(Boolean)
  for (const py of candidates) {
    const r = spawnSync(py, ['-c', 'import yaml'], { encoding: 'utf8' })
    if (!r.error && r.status === 0) return py
  }
  return null
}

test('release-vars.sh renders GitLab & GitHub layouts safely, derives default Cosign policy, rejects unsafe metacharacters, enforces D18 guard, and keeps public docs clean', () => {
  const tmp = mkTempDir('p2p-relvars-')
  try {
    // 1. GitLab layout rendering
    const glOutDir = path.join(tmp, 'rendered-gitlab')
    const glBase = 'https://git.example.invalid/org/hermes-p2p/-/releases'
    const ver = '1.2.3'
    const glImg = 'registry.example.invalid/org/hermes-p2p@sha256:' + 'a'.repeat(64)
    const glIssuer = 'https://git.example.invalid'
    const glIdRe = '^https://git\\.example\\.invalid/org/hermes-p2p//\\.gitlab-ci\\.yml@refs/tags/v.*$'

    const rGl = spawnSync('sh', [
      RELEASE_VARS,
      '--release-base-url', glBase,
      '--image', glImg,
      '--version', ver,
      '--cosign-oidc-issuer', glIssuer,
      '--cosign-identity-regexp', glIdRe,
      '--out-dir', glOutDir
    ], { encoding: 'utf8', env: cleanTestEnv() })
    assert.equal(rGl.status, 0, rGl.stdout + rGl.stderr)

    const glInstall = fs.readFileSync(path.join(glOutDir, 'install.sh'), 'utf8')
    const glCompose = fs.readFileSync(path.join(glOutDir, 'deploy', 'docker', 'compose.p2p.yml'), 'utf8')
    assert.ok(glInstall.includes(`DEFAULT_RELEASE_BASE_URL='${glBase}'`), 'GitLab base URL must be single-quoted outside parameter expansion')
    assert.ok(glInstall.includes(`DEFAULT_IMAGE='${glImg}'`))
    assert.ok(glInstall.includes('RELEASE_BASE_URL="${HERMES_P2P_RELEASE_BASE_URL:-$DEFAULT_RELEASE_BASE_URL}"'))
    assert.ok(glInstall.includes(`DEFAULT_VERSION='${ver}'`))
    assert.ok(glCompose.includes(glImg))
    assert.equal(fs.existsSync(path.join(glOutDir, 'README.md')), false, 'release-vars.sh should not unnecessarily render placeholder-free README.md')
    assert.equal(fs.existsSync(path.join(glOutDir, 'docs')), false, 'release-vars.sh should not unnecessarily render placeholder-free docs/')
    assert.equal(spawnSync('sh', [RELEASE_VARS, '--check-no-placeholders', glOutDir], { encoding: 'utf8', env: cleanTestEnv() }).status, 0)

    // 2. GitHub layout rendering ({VERSION} URL pattern + ghcr digest + GitHub OIDC)
    const ghOutDir = path.join(tmp, 'rendered-github')
    const ghBase = 'https://github.com/angelos-chat/hermes-p2p/releases/download/v{VERSION}'
    const ghImg = 'ghcr.io/angelos-chat/hermes-p2p@sha256:' + 'b'.repeat(64)
    const ghIssuer = 'https://token.actions.githubusercontent.com'
    const ghIdRe = '^https://github\\.com/angelos-chat/hermes-p2p/\\.github/workflows/release-image\\.yml@refs/tags/v.*$'

    const rGh = spawnSync('sh', [
      RELEASE_VARS,
      '--release-base-url', ghBase,
      '--image', ghImg,
      '--version', ver,
      '--cosign-oidc-issuer', ghIssuer,
      '--cosign-identity-regexp', ghIdRe,
      '--out-dir', ghOutDir
    ], { encoding: 'utf8', env: cleanTestEnv() })
    assert.equal(rGh.status, 0, rGh.stdout + rGh.stderr)

    const ghInstall = fs.readFileSync(path.join(ghOutDir, 'install.sh'), 'utf8')
    const ghCompose = fs.readFileSync(path.join(ghOutDir, 'deploy', 'docker', 'compose.p2p.yml'), 'utf8')
    assert.ok(ghInstall.includes(`DEFAULT_RELEASE_BASE_URL='${ghBase}'`))
    assert.ok(ghInstall.includes(`DEFAULT_IMAGE='${ghImg}'`))
    assert.ok(ghInstall.includes('RELEASE_BASE_URL="${HERMES_P2P_RELEASE_BASE_URL:-$DEFAULT_RELEASE_BASE_URL}"'))
    assert.ok(ghInstall.includes(`DEFAULT_VERSION='${ver}'`))
    assert.ok(ghCompose.includes(ghImg))
    assert.equal(spawnSync('sh', [RELEASE_VARS, '--check-no-placeholders', ghOutDir], { encoding: 'utf8', env: cleanTestEnv() }).status, 0)

    // 2b. GitLab {VERSION} pattern with trailing /downloads segment (previously corrupted by ${...:-...v{VERSION}/downloads})
    const glPatOutDir = path.join(tmp, 'rendered-gitlab-pat')
    const glPatBase = 'https://git.example.invalid/org/hermes-p2p/-/releases/v{VERSION}/downloads'
    const rGlPat = spawnSync('sh', [
      RELEASE_VARS,
      '--release-base-url', glPatBase,
      '--image', glImg,
      '--version', ver,
      '--out-dir', glPatOutDir
    ], { encoding: 'utf8', env: cleanTestEnv() })
    assert.equal(rGlPat.status, 0, rGlPat.stdout + rGlPat.stderr)

    // Execute the RENDERED installer initialization + release_download_base() with and without
    // HERMES_P2P_RELEASE_BASE_URL across GitHub and GitLab rendered scripts!
    const evalRenderedInstall = (renderedInstallPath, v, overrideUrl) => {
      const src = fs.readFileSync(renderedInstallPath, 'utf8')
      const initMatch = /^DEFAULT_RELEASE_BASE_URL=[\s\S]*?^esac$/m.exec(src)
      const fnDie = /^die\(\) \{[^\n]*\}/m.exec(src)
      const fnRdb = /^release_download_base\(\) \{[\s\S]*?^\}/m.exec(src)
      assert.ok(initMatch && fnDie && fnRdb, 'rendered install.sh must contain default init, die(), and release_download_base()')
      const probe = path.join(tmp, 'probe-' + Math.random().toString(36).slice(2) + '.sh')
      fs.writeFileSync(probe, `REAL_UID=1000\nIS_INSTALLED_SCRIPT=0\n${initMatch[0]}\n${fnDie[0]}\n${fnRdb[0]}\nrelease_download_base "$1"\n`, { mode: 0o644 })
      const env = cleanTestEnv(overrideUrl !== undefined ? { HERMES_P2P_RELEASE_BASE_URL: overrideUrl } : {})
      return spawnSync('sh', ['-eu', probe, v], { encoding: 'utf8', env })
    }

    assert.equal(evalRenderedInstall(path.join(ghOutDir, 'install.sh'), '1.2.3').stdout, 'https://github.com/angelos-chat/hermes-p2p/releases/download/v1.2.3')
    assert.equal(
      evalRenderedInstall(path.join(ghOutDir, 'install.sh'), '1.2.3', 'https://mirror.example.invalid/releases/download').stdout,
      'https://mirror.example.invalid/releases/download/v1.2.3',
      'rendered GitHub install.sh with HERMES_P2P_RELEASE_BASE_URL override must not append stray closing brace'
    )
    assert.equal(
      evalRenderedInstall(path.join(ghOutDir, 'install.sh'), '1.2.3', 'https://git.example.invalid/org/hermes-p2p/-/releases').stdout,
      'https://git.example.invalid/org/hermes-p2p/-/releases/v1.2.3/downloads'
    )
    assert.equal(
      evalRenderedInstall(path.join(glPatOutDir, 'install.sh'), '1.2.3').stdout,
      'https://git.example.invalid/org/hermes-p2p/-/releases/v1.2.3/downloads',
      'rendered {VERSION}/downloads pattern must not be truncated by POSIX brace expansion'
    )
    assert.equal(
      evalRenderedInstall(path.join(glPatOutDir, 'install.sh'), '1.2.3', 'https://mirror.example.invalid/releases/download').stdout,
      'https://mirror.example.invalid/releases/download/v1.2.3'
    )
    assert.equal(
      evalRenderedInstall(path.join(glOutDir, 'install.sh'), '1.2.3').stdout,
      'https://git.example.invalid/org/hermes-p2p/-/releases/v1.2.3/downloads'
    )
    assert.equal(
      evalRenderedInstall(path.join(glOutDir, 'install.sh'), '1.2.3', 'https://github.com/angelos-chat/hermes-p2p/releases/download').stdout,
      'https://github.com/angelos-chat/hermes-p2p/releases/download/v1.2.3'
    )

    // 2c. Default Cosign OIDC derivation in release-vars.sh when --cosign-* flags are omitted
    const synthRepo = path.join(tmp, 'synth-repo')
    fs.mkdirSync(path.join(synthRepo, 'scripts'), { recursive: true })
    fs.copyFileSync(RELEASE_VARS, path.join(synthRepo, 'scripts', 'release-vars.sh'))
    fs.writeFileSync(
      path.join(synthRepo, 'install.sh'),
      'ISSUER=@@COSIGN_OIDC_ISSUER@@\nIDENT=@@COSIGN_IDENTITY_REGEXP@@\nBASE=@@RELEASE_BASE_URL@@\n'
    )
    const synthOutGhPat = path.join(tmp, 'synth-out-gh-pat')
    const rDeriveGhPat = spawnSync('sh', [
      path.join(synthRepo, 'scripts', 'release-vars.sh'),
      '--release-base-url', 'https://github.com/angelos-chat/hermes-p2p/releases/download/v{VERSION}',
      '--image', ghImg,
      '--version', ver,
      '--out-dir', synthOutGhPat
    ], { encoding: 'utf8', env: cleanTestEnv() })
    assert.equal(rDeriveGhPat.status, 0, rDeriveGhPat.stdout + rDeriveGhPat.stderr)
    const derivedGhPat = fs.readFileSync(path.join(synthOutGhPat, 'install.sh'), 'utf8')
    assert.ok(derivedGhPat.includes('ISSUER=https://token.actions.githubusercontent.com\n'))
    assert.ok(derivedGhPat.includes('IDENT=^https://github\\.com/angelos-chat/hermes-p2p/\\.github/workflows/release-image\\.yml@refs/tags/v.*$\n'))

    const synthOutGhBare = path.join(tmp, 'synth-out-gh-bare')
    const rDeriveGhBare = spawnSync('sh', [
      path.join(synthRepo, 'scripts', 'release-vars.sh'),
      '--release-base-url', 'https://github.com/angelos-chat/hermes-p2p/releases/download///',
      '--image', ghImg,
      '--version', ver,
      '--out-dir', synthOutGhBare
    ], { encoding: 'utf8', env: cleanTestEnv() })
    assert.equal(rDeriveGhBare.status, 0, rDeriveGhBare.stdout + rDeriveGhBare.stderr)
    const derivedGhBare = fs.readFileSync(path.join(synthOutGhBare, 'install.sh'), 'utf8')
    assert.ok(derivedGhBare.includes('ISSUER=https://token.actions.githubusercontent.com\n'))
    assert.ok(derivedGhBare.includes('IDENT=^https://github\\.com/angelos-chat/hermes-p2p/\\.github/workflows/release-image\\.yml@refs/tags/v.*$\n'))
    assert.ok(derivedGhBare.includes('BASE=https://github.com/angelos-chat/hermes-p2p/releases/download\n'))

    const synthOutGl = path.join(tmp, 'synth-out-gl')
    const rDeriveGl = spawnSync('sh', [
      path.join(synthRepo, 'scripts', 'release-vars.sh'),
      '--release-base-url', 'https://git.example.invalid/org/hermes-p2p/-/releases',
      '--image', glImg,
      '--version', ver,
      '--out-dir', synthOutGl
    ], { encoding: 'utf8', env: cleanTestEnv() })
    assert.equal(rDeriveGl.status, 0, rDeriveGl.stdout + rDeriveGl.stderr)
    const derivedGl = fs.readFileSync(path.join(synthOutGl, 'install.sh'), 'utf8')
    assert.ok(derivedGl.includes('ISSUER=https://git.example.invalid\n'))
    assert.ok(derivedGl.includes('IDENT=^https://git\\.example\\.invalid/org/hermes-p2p//\\.gitlab-ci\\.yml@refs/tags/v.*$\n'))

    // Real release-vars.sh also succeeds on GitHub layout with --cosign-* flags omitted
    const ghDefaultOut = path.join(tmp, 'rendered-github-defaults')
    const rGhDef = spawnSync('sh', [
      RELEASE_VARS,
      '--release-base-url', ghBase,
      '--image', ghImg,
      '--version', ver,
      '--out-dir', ghDefaultOut
    ], { encoding: 'utf8', env: cleanTestEnv() })
    assert.equal(rGhDef.status, 0, rGhDef.stdout + rGhDef.stderr)

    // 3. Unit-test install.sh's release_download_base() across valid layouts and hostile/malformed inputs
    const installSrc = fs.readFileSync(path.join(REPO, 'install.sh'), 'utf8')
    const fnDie = /^die\(\) \{[^\n]*\}/m.exec(installSrc)
    const fnRdb = /^release_download_base\(\) \{[\s\S]*?^\}/m.exec(installSrc)
    assert.ok(fnDie && fnRdb, 'die() and release_download_base() must exist in install.sh')
    assert.ok(installSrc.includes("curl --proto '=https' --tlsv1.2 -fsSLg -o \"$tb_file\" -- \"${dl_base}/${tar_name}\""), 'install.sh must pass -g and -- to curl for tarball download')
    assert.ok(installSrc.includes("curl --proto '=https' --tlsv1.2 -fsSLg -o \"$sums_file\" -- \"${dl_base}/SHA256SUMS\""), 'install.sh must pass -g and -- to curl for SHA256SUMS download')

    const rdbHarness = path.join(tmp, 'rdb.sh')
    fs.writeFileSync(rdbHarness, `${fnDie[0]}\n${fnRdb[0]}\n`, { mode: 0o644 })

    const evalRdb = (baseUrl, v) => spawnSync('sh', [
      '-eu', '-c', '. "$1"; RELEASE_BASE_URL="$2"; release_download_base "$3"', '_', rdbHarness, baseUrl, v
    ], { encoding: 'utf8', env: cleanTestEnv() })

    assert.equal(evalRdb('https://git.example.invalid/org/hermes-p2p/-/releases', '1.2.3').stdout, 'https://git.example.invalid/org/hermes-p2p/-/releases/v1.2.3/downloads')
    assert.equal(evalRdb('https://git.example.invalid/org/hermes-p2p/-/releases///', '2.0.0').stdout, 'https://git.example.invalid/org/hermes-p2p/-/releases/v2.0.0/downloads')
    assert.equal(evalRdb('https://git.example.invalid/org/hermes-p2p/-/releases/v{VERSION}/downloads', '1.2.3').stdout, 'https://git.example.invalid/org/hermes-p2p/-/releases/v1.2.3/downloads')
    assert.equal(evalRdb('https://github.com/angelos-chat/hermes-p2p/releases/download/v{VERSION}', '1.2.3').stdout, 'https://github.com/angelos-chat/hermes-p2p/releases/download/v1.2.3')
    assert.equal(evalRdb('https://github.com/angelos-chat/hermes-p2p/releases/download/v{VERSION}///', '2.0.0-rc.1').stdout, 'https://github.com/angelos-chat/hermes-p2p/releases/download/v2.0.0-rc.1')
    assert.equal(evalRdb('https://github.com/angelos-chat/hermes-p2p/releases/download', '1.2.3').stdout, 'https://github.com/angelos-chat/hermes-p2p/releases/download/v1.2.3')
    assert.equal(evalRdb('https://github.com/angelos-chat/hermes-p2p/releases/download///', '1.2.3').stdout, 'https://github.com/angelos-chat/hermes-p2p/releases/download/v1.2.3')
    const rUnrendered = evalRdb('@@RELEASE_BASE_URL@@', '1.2.3')
    assert.equal(rUnrendered.status, 1, 'unrendered @@RELEASE_BASE_URL@@ must fail closed')
    assert.match(rUnrendered.stderr, /RELEASE_BASE_URL is not configured/)

    // Negative URL validation tests (curl option injection, non-https, globbing, query/fragment, quotes, whitespace/control chars)
    const badUrls = [
      '--config=/etc/passwd',
      'http://github.com/angelos-chat/hermes-p2p/releases/download',
      'file:///etc/passwd',
      'https:///no-host',
      'https://github.com/angelos-chat/hermes-p2p/releases/download?x=1',
      'https://github.com/angelos-chat/hermes-p2p/releases/download#frag',
      'https://github.com/angelos-chat/hermes-p2p/releases/download/{a,b}',
      'https://github.com/angelos-chat/hermes-p2p/releases/download/v{VERSION}}',
      'https://github.com/angelos-chat/hermes-p2p/releases/download/v[0-9]',
      "https://github.com/angelos-chat/hermes-p2p/releases/download/a'b",
      'https://github.com/angelos-chat/hermes-p2p/releases/download/a"b',
      'https://github.com/angelos-chat/hermes-p2p/releases/download/a b',
      'https://github.com/angelos-chat/hermes-p2p/releases/download/a\tb',
      'https://github.com/angelos-chat/hermes-p2p/releases/download/a\nb',
      'https://github.com/angelos-chat/hermes-p2p/releases/download/a\rb',
      'https://github.com/angelos-chat/hermes-p2p/releases/download/a\x01b'
    ]
    for (const bad of badUrls) {
      const rBad = evalRdb(bad, '1.2.3')
      assert.notEqual(rBad.status, 0, `release_download_base must reject unsafe URL: ${JSON.stringify(bad)}`)
      assert.match(rBad.stderr, /invalid RELEASE_BASE_URL/)
    }

    // 4. Checked-in source templates retain placeholders, while public docs are clean and runnable
    assert.ok(installSrc.includes('@@RELEASE_BASE_URL@@'))
    assert.ok(installSrc.includes('@@VERSION@@'))
    assert.ok(installSrc.includes('@@IMAGE@@'))
    assert.ok(fs.readFileSync(path.join(REPO, 'deploy', 'docker', 'compose.p2p.yml'), 'utf8').includes('@@IMAGE@@'))

    const publicDocFiles = [
      path.join(REPO, 'README.md'),
      path.join(REPO, 'SECURITY.md'),
      ...fs.readdirSync(path.join(REPO, 'docs')).filter(f => f.endsWith('.md')).map(f => path.join(REPO, 'docs', f))
    ]
    for (const docPath of publicDocFiles) {
      const txt = fs.readFileSync(docPath, 'utf8')
      const relDoc = path.relative(REPO, docPath)
      assert.equal(/@@[A-Z][A-Z0-9_]*@@/.test(txt), false, `public doc ${relDoc} must not expose raw @@...@@ placeholders`)
      assert.equal(txt.includes('/-/releases'), false, `public doc ${relDoc} must not leak GitLab release URLs`)
      assert.equal(txt.includes('gitlab.com'), false, `public doc ${relDoc} must not leak gitlab.com URLs`)
      assert.equal(txt.includes('GitLab OIDC'), false, `public doc ${relDoc} must not reference GitLab OIDC`)
      assert.equal(/curl[^\n]*\|\s*(sudo\s+)?sh\b/.test(txt), false, `public doc ${relDoc} must not pipe curl into sh`)
      for (const m of txt.matchAll(/https:\/\/[^\s)"'`>]+releases[^\s)"'`>]*/g)) {
        assert.ok(
          m[0].startsWith('https://github.com/angelos-chat/hermes-p2p/releases'),
          `public doc ${relDoc} release URL must point to angelos-chat/hermes-p2p: ${m[0]}`
        )
      }
      for (const m of txt.matchAll(/ghcr\.io\/[^\s)"'`>]+/g)) {
        assert.ok(
          m[0].startsWith('ghcr.io/angelos-chat/hermes-p2p'),
          `public doc ${relDoc} ghcr.io ref must point to angelos-chat/hermes-p2p: ${m[0]}`
        )
      }
    }
    const readmeSrc = fs.readFileSync(path.join(REPO, 'README.md'), 'utf8')
    const dockerDocSrc = fs.readFileSync(path.join(REPO, 'docs', 'docker.md'), 'utf8')
    const vpsDocSrc = fs.readFileSync(path.join(REPO, 'docs', 'vps.md'), 'utf8')
    for (const [name, txt] of [['README.md', readmeSrc], ['docs/docker.md', dockerDocSrc], ['docs/vps.md', vpsDocSrc]]) {
      assert.equal(/v1\.0\.0-rc\./.test(txt), false, `${name} must not hardcode an rc version in release URLs`)
      const cosignIdx = txt.indexOf('cosign verify-blob')
      const shaIdx = txt.indexOf('sha256sum -c SHA256SUMS')
      assert.ok(cosignIdx > 0 && shaIdx > cosignIdx, `${name} must place cosign verify-blob before sha256sum -c`)
    }
    assert.ok(readmeSrc.includes('https://github.com/angelos-chat/hermes-p2p/releases/latest/download/install.sh'))
    assert.ok(readmeSrc.includes('https://github.com/angelos-chat/hermes-p2p/releases/latest/download/compose.p2p.yml'))
    assert.ok(readmeSrc.includes('https://token.actions.githubusercontent.com'))
    assert.ok(readmeSrc.includes('download/<tag>'))
    assert.match(readmeSrc, /`latest` covers stable releases only/)

    // 4b. Verify README cosign verify block passes sh -n and works under plain sh (including fail-closed on curl error)
    const readmeVerifyMatch = /```sh\n(\(\n  set -eu\n  curl[^\n]+compose\.p2p\.yml[\s\S]*?cosign verify[\s\S]*?\n\))\n```/.exec(readmeSrc)
    assert.ok(readmeVerifyMatch, 'README.md must contain a subshell-guarded compose download + cosign verify block')
    assert.equal(spawnSync('sh', ['-n'], { input: readmeVerifyMatch[1] + '\n', encoding: 'utf8' }).status, 0, 'README verify block must pass sh -n')
    const verifyRunDir = path.join(tmp, 'readme-verify-run')
    const verifyStubBin = path.join(verifyRunDir, 'bin')
    fs.mkdirSync(verifyStubBin, { recursive: true })
    const cosignLog = path.join(verifyRunDir, 'cosign.log')
    fs.writeFileSync(path.join(verifyStubBin, 'curl'), `#!/bin/sh\ncp "${path.join(ghOutDir, 'deploy', 'docker', 'compose.p2p.yml')}" ./compose.p2p.yml\n`, { mode: 0o755 })
    fs.writeFileSync(path.join(verifyStubBin, 'cosign'), `#!/bin/sh\nprintf '%s\\n' "$@" > "${cosignLog}"\n`, { mode: 0o755 })
    const rReadmeVerify = spawnSync('sh', ['-c', readmeVerifyMatch[1]], {
      cwd: verifyRunDir,
      encoding: 'utf8',
      env: cleanTestEnv({ PATH: `${verifyStubBin}:${process.env.PATH}` })
    })
    assert.equal(rReadmeVerify.status, 0, rReadmeVerify.stdout + rReadmeVerify.stderr)
    assert.ok(fs.readFileSync(cosignLog, 'utf8').includes(ghImg), 'README verify snippet must extract and verify the exact pinned image from compose.p2p.yml')

    // 4c. Verify docs/docker.md manual key-gen block passes sh -n and works under plain sh (loading & validating .env)
    const dockerKeyMatch = /```sh\n(\(\n  set -eu\n  set -a; \. \.\/\.env; set \+a[\s\S]*?docker compose[^\n]+up -d\n\))\n```/.exec(dockerDocSrc)
    assert.ok(dockerKeyMatch, 'docs/docker.md must contain the subshell-guarded .env-loading manual key-gen block')
    assert.equal(spawnSync('sh', ['-n'], { input: dockerKeyMatch[1] + '\n', encoding: 'utf8' }).status, 0, 'docs/docker.md manual block must pass sh -n')
    const dockerRunDir = path.join(tmp, 'docker-doc-run')
    const dockerStubBin = path.join(dockerRunDir, 'bin')
    fs.mkdirSync(dockerStubBin, { recursive: true })
    fs.copyFileSync(path.join(ghOutDir, 'deploy', 'docker', 'compose.p2p.yml'), path.join(dockerRunDir, 'compose.p2p.yml'))
    const dockerLog = path.join(dockerRunDir, 'docker.log')
    fs.writeFileSync(path.join(dockerStubBin, 'docker'), `#!/bin/sh\nprintf '%s\\n' "$*" >> "${dockerLog}"\n`, { mode: 0o755 })
    fs.writeFileSync(path.join(dockerRunDir, '.env'), 'HERMES_P2P_UID=10000\nHERMES_P2P_GID=10000\n')
    const rDocOk = spawnSync('sh', ['-c', dockerKeyMatch[1]], {
      cwd: dockerRunDir,
      encoding: 'utf8',
      env: cleanTestEnv({ PATH: `${dockerStubBin}:${process.env.PATH}` })
    })
    assert.equal(rDocOk.status, 0, rDocOk.stdout + rDocOk.stderr)
    const dockerCalls = fs.readFileSync(dockerLog, 'utf8')
    assert.ok(dockerCalls.includes('--user 10000:10000'), 'docs/docker.md recipe must pass loaded numeric UID:GID to docker run')
    assert.ok(dockerCalls.includes(ghImg), 'docs/docker.md recipe must pass extracted pinned image to docker run')

    // Missing or non-numeric UID/GID in .env must fail cleanly under plain sh
    for (const badEnv of ['', 'HERMES_P2P_UID=10000\n', 'HERMES_P2P_UID=root\nHERMES_P2P_GID=10000\n']) {
      fs.writeFileSync(path.join(dockerRunDir, '.env'), badEnv)
      fs.writeFileSync(dockerLog, '')
      const rDocBad = spawnSync('sh', ['-c', dockerKeyMatch[1]], {
        cwd: dockerRunDir,
        encoding: 'utf8',
        env: cleanTestEnv({ PATH: `${dockerStubBin}:${process.env.PATH}` })
      })
      assert.notEqual(rDocBad.status, 0, `docs/docker.md recipe must reject invalid .env: ${JSON.stringify(badEnv)}`)
      assert.match(rDocBad.stderr, /numeric HERMES_P2P_UID and HERMES_P2P_GID/)
      assert.equal(fs.readFileSync(dockerLog, 'utf8'), '', 'invalid .env must abort before invoking docker')
    }

    // 4d. Verify README Option A, docs/vps.md install recipe, and docs/docker.md download-verify recipe verbatim under plain sh:
    // failing checksum or failing curl MUST abort non-zero and NEVER execute install.sh.
    const readmeOptAMatch = /### Option A[^\n]*\n\n```sh\n([\s\S]*?)\n```/.exec(readmeSrc)
    assert.ok(readmeOptAMatch, 'README.md must contain Option A shell block')
    const vpsInstallMatch = /### Download, verify, then run[^\n]*\n[\s\S]*?```sh\n([\s\S]*?)\n```/.exec(vpsDocSrc)
    assert.ok(vpsInstallMatch, 'docs/vps.md must contain Download, verify, then run shell block')
    const dockerDlMatch = /## Manual Compose Deployment[\s\S]*?```sh\n([\s\S]*?)\n```/.exec(dockerDocSrc)
    assert.ok(dockerDlMatch, 'docs/docker.md must contain Manual Compose Deployment download/verify shell block')

    for (const [docLabel, snippet, expectSudo] of [
      ['README-option-a', readmeOptAMatch[1], false],
      ['docs-vps-install', vpsInstallMatch[1], true]
    ]) {
      assert.equal(spawnSync('sh', ['-n'], { input: snippet + '\n', encoding: 'utf8' }).status, 0, `${docLabel} must pass sh -n`)
      const runRecipe = (caseName, { curlStatus = 0, goodChecksum = true }) => {
        const d = path.join(tmp, `${docLabel}-${caseName}`)
        const b = path.join(d, 'bin')
        fs.mkdirSync(b, { recursive: true })
        const fixture = 'printf "RUN:%s\\n" "$*" > executed\n'
        fs.writeFileSync(path.join(d, 'install.sh'), fixture)
        const digest = goodChecksum
          ? crypto.createHash('sha256').update(fixture).digest('hex')
          : '0'.repeat(64)
        fs.writeFileSync(path.join(d, 'SHA256SUMS'), `${digest}  install.sh\n${'a'.repeat(64)}  compose.p2p.yml\n`)
        fs.writeFileSync(path.join(b, 'curl'), `#!/bin/sh\nexit ${curlStatus}\n`, { mode: 0o755 })
        if (expectSudo) {
          fs.writeFileSync(path.join(b, 'sudo'), '#!/bin/sh\nexec "$@"\n', { mode: 0o755 })
        }
        const snippetPath = path.join(d, 'snippet.sh')
        fs.writeFileSync(snippetPath, snippet + '\n')
        const res = spawnSync('sh', [snippetPath], {
          cwd: d,
          encoding: 'utf8',
          env: cleanTestEnv({ PATH: `${b}:${process.env.PATH}` })
        })
        return { res, executedPath: path.join(d, 'executed') }
      }

      // Failing checksum under plain `sh` must return non-zero and NOT run install.sh
      const badSum = runRecipe('bad-checksum', { curlStatus: 0, goodChecksum: false })
      assert.notEqual(badSum.res.status, 0, `${docLabel}: failing checksum must exit non-zero under plain sh`)
      assert.equal(fs.existsSync(badSum.executedPath), false, `${docLabel}: failing checksum must NEVER execute install.sh`)
      assert.match(badSum.res.stdout + badSum.res.stderr, /FAILED/)

      // Failing curl with pre-existing valid files must also abort before executing install.sh
      const badCurl = runRecipe('bad-curl', { curlStatus: 22, goodChecksum: true })
      assert.equal(badCurl.res.status, 22, `${docLabel}: failing curl must exit non-zero under plain sh`)
      assert.equal(fs.existsSync(badCurl.executedPath), false, `${docLabel}: failing curl must NEVER execute install.sh`)

      // Valid checksum runs install.sh cleanly
      const goodSum = runRecipe('good-checksum', { curlStatus: 0, goodChecksum: true })
      assert.equal(goodSum.res.status, 0, `${docLabel} good path failed: ${goodSum.res.stdout + goodSum.res.stderr}`)
      assert.equal(fs.existsSync(goodSum.executedPath), true, `${docLabel}: valid checksum must execute install.sh`)
      if (expectSudo) {
        assert.match(fs.readFileSync(goodSum.executedPath, 'utf8'), /--mode systemd/)
      }
    }

    // docs/docker.md download + checksum verify block must pass sh -n and fail non-zero under plain sh on bad curl or bad checksum
    assert.equal(spawnSync('sh', ['-n'], { input: dockerDlMatch[1] + '\n', encoding: 'utf8' }).status, 0, 'docs/docker.md download block must pass sh -n')
    const dockerDlDir = path.join(tmp, 'docs-docker-dl-bad')
    const dockerDlBin = path.join(dockerDlDir, 'bin')
    fs.mkdirSync(dockerDlBin, { recursive: true })
    fs.writeFileSync(path.join(dockerDlDir, 'compose.p2p.yml'), 'fixture\n')
    fs.writeFileSync(path.join(dockerDlDir, 'SHA256SUMS'), `${'0'.repeat(64)}  compose.p2p.yml\n`)
    fs.writeFileSync(path.join(dockerDlBin, 'curl'), '#!/bin/sh\nexit 0\n', { mode: 0o755 })
    const rDockerDlBad = spawnSync('sh', ['-c', dockerDlMatch[1]], {
      cwd: dockerDlDir,
      encoding: 'utf8',
      env: cleanTestEnv({ PATH: `${dockerDlBin}:${process.env.PATH}` })
    })
    assert.notEqual(rDockerDlBad.status, 0, 'docs/docker.md download/verify block must fail non-zero on checksum mismatch')
    assert.match(rDockerDlBad.stdout + rDockerDlBad.stderr, /FAILED/)

    // 5. Placeholder guard MUST FAIL if ANY @@TOKEN@@ survives anywhere in scanned dir
    for (const token of ['@@IMAGE@@', '@@VERSION@@', '@@RELEASE_BASE_URL@@', '@@COSIGN_OIDC_ISSUER@@', '@@COSIGN_IDENTITY_REGEXP@@']) {
      const badDir = path.join(tmp, 'bad-' + token.replace(/[^A-Z]/g, ''))
      fs.mkdirSync(badDir)
      fs.writeFileSync(path.join(badDir, 'leaked.txt'), `leaked: ${token}\n`)
      const rBad = spawnSync('sh', [RELEASE_VARS, '--check-no-placeholders', badDir], { encoding: 'utf8', env: cleanTestEnv() })
      assert.equal(rBad.status, 1, `guard must reject ${token}`)
      assert.match(rBad.stderr, /unsubstituted placeholder/)
    }

    // Refuses @@, quotes, shell metacharacters, whitespace/CR/LF, non-https, and stray braces inside replacement values
    const badSubstCases = [
      ['--release-base-url', '@@RELEASE_BASE_URL@@'],
      ['--release-base-url', "https://example.invalid/a'b"],
      ['--release-base-url', 'https://example.invalid/a"b'],
      ['--release-base-url', 'https://example.invalid/$(id)'],
      ['--release-base-url', 'https://example.invalid/`id`'],
      ['--release-base-url', 'https://example.invalid/a;id'],
      ['--release-base-url', 'https://example.invalid/a|b'],
      ['--release-base-url', 'https://example.invalid/a&b'],
      ['--release-base-url', 'https://example.invalid/a\\b'],
      ['--release-base-url', 'http://example.invalid/releases/download'],
      ['--release-base-url', 'https://example.invalid/releases/{FOO}'],
      ['--release-base-url', 'https://example.invalid/releases/v{VERSION}}'],
      ['--release-base-url', 'https://example.invalid/a\nb'],
      ['--image', "ghcr.io/angelos-chat/hermes-p2p'$(id)"],
      ['--image', 'ghcr.io/angelos-chat/hermes-p2p{1}'],
      ['--version', '1.2.3;id'],
      ['--cosign-oidc-issuer', 'https://token.actions.githubusercontent.com"'],
      ['--cosign-identity-regexp', '@@COSIGN_IDENTITY_REGEXP@@'],
      ['--cosign-identity-regexp', "^https://github\\.com/'evil$"],
      ['--cosign-identity-regexp', '^https://github\\.com/$(id)$']
    ]
    for (const [flag, badVal] of badSubstCases) {
      const args = {
        '--release-base-url': ghBase,
        '--image': ghImg,
        '--version': ver,
        '--cosign-oidc-issuer': ghIssuer,
        '--cosign-identity-regexp': ghIdRe
      }
      args[flag] = badVal
      const rBadArg = spawnSync('sh', [
        RELEASE_VARS,
        '--release-base-url', args['--release-base-url'],
        '--image', args['--image'],
        '--version', args['--version'],
        '--cosign-oidc-issuer', args['--cosign-oidc-issuer'],
        '--cosign-identity-regexp', args['--cosign-identity-regexp'],
        '--out-dir', path.join(tmp, 'bad-out')
      ], { encoding: 'utf8', env: cleanTestEnv() })
      assert.equal(rBadArg.status, 2, `release-vars.sh must reject ${flag}=${JSON.stringify(badVal)} (got status=${rBadArg.status})`)
    }

    // Guard must NEVER rely on GNU `grep -I` (fails silently on Alpine/BusyBox) and MUST fail closed on scanner error!
    const relVarsSrc = fs.readFileSync(RELEASE_VARS, 'utf8')
    assert.ok(!relVarsSrc.includes('grep -rnI'), 'release-vars.sh must not use non-POSIX grep -I')
    const brokenAwkDir = path.join(tmp, 'broken-awk-bin')
    fs.mkdirSync(brokenAwkDir)
    fs.writeFileSync(path.join(brokenAwkDir, 'awk'), '#!/bin/sh\necho "awk error" >&2\nexit 2\n', { mode: 0o755 })
    fs.chmodSync(path.join(brokenAwkDir, 'awk'), 0o755)
    const rBrokenScan = spawnSync('/bin/sh', [RELEASE_VARS, '--check-no-placeholders', glOutDir], {
      encoding: 'utf8',
      env: cleanTestEnv({ PATH: `${brokenAwkDir}:/usr/local/bin:/usr/bin:/bin` })
    })
    assert.equal(rBrokenScan.status, 1, 'placeholder guard must fail closed when scanner errors')
    assert.match(rBrokenScan.stderr, /placeholder scanner failed/)
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('check-route-drift.py/.mjs parses upstream Python AST dict keys, HTTP methods, and audio WS paths', () => {
  const realShapeUpstream = [
    '# Upstream native_http.py realistic AST shape',
    'PROFILE_COLLECTION_ROUTES: dict[str, frozenset[str]] = {',
    "    'active': frozenset({'GET', 'POST'}),",
    "    'import': frozenset({'POST'}),",
    "    'projects/tree': frozenset({'GET'}),",
    "    'sessions': frozenset({'GET'}),",
    "    'sessions/pull-requests': frozenset({'POST'}),",
    "    'sessions/sidebar': frozenset({'GET'}),",
    '}',
    "AUDIO_STREAM_PATHS = frozenset({'/api/audio/speak-stream', '/api/audio/transcribe-stream'})",
    ''
  ].join('\n')

  // 1. Exact match passes
  const okRes = checkRouteDrift(realShapeUpstream)
  assert.equal(okRes.ok, true, JSON.stringify(okRes))
  assert.deepEqual(okRes.missingInServer, [])
  assert.deepEqual(okRes.missingInUpstream, [])
  assert.deepEqual(okRes.methodDrift, {})
  assert.deepEqual(okRes.missingWsInServer, [])

  // 2. Upstream adds a bare dict key (previously missed by regex!) -> detected!
  const addedRoute = realShapeUpstream.replace(
    "    'sessions/sidebar': frozenset({'GET'}),",
    "    'sessions/sidebar': frozenset({'GET'}),\n    'brand/new-route': frozenset({'POST'}),"
  )
  const addRes = checkRouteDrift(addedRoute)
  assert.equal(addRes.ok, false)
  assert.deepEqual(addRes.missingInServer, ['brand/new-route'])

  // 3. Upstream removes a route -> detected!
  const removedRoute = realShapeUpstream.replace("    'import': frozenset({'POST'}),\n", '')
  const remRes = checkRouteDrift(removedRoute)
  assert.equal(remRes.ok, false)
  assert.deepEqual(remRes.missingInUpstream, ['import'])

  // 4. Upstream changes HTTP methods on an existing route -> detected!
  const methodChanged = realShapeUpstream.replace(
    "    'sessions': frozenset({'GET'}),",
    "    'sessions': frozenset({'GET', 'DELETE'}),"
  )
  const methRes = checkRouteDrift(methodChanged)
  assert.equal(methRes.ok, false)
  assert.deepEqual(methRes.methodDrift.sessions, { server: ['GET'], upstream: ['DELETE', 'GET'] })

  // 5. Upstream adds a new audio WS stream path -> detected!
  const wsAdded = realShapeUpstream.replace(
    "'/api/audio/transcribe-stream'",
    "'/api/audio/transcribe-stream', '/api/audio/new-stream'"
  )
  const wsRes = checkRouteDrift(wsAdded)
  assert.equal(wsRes.ok, false)
  assert.deepEqual(wsRes.missingWsInServer, ['/api/audio/new-stream'])

  // 6. Upstream refactors/renames PROFILE_COLLECTION_ROUTES -> fails loudly (never silent pass!)
  const missingTable = 'OTHER_ROUTES = {"foo": {"GET"}}\n'
  const missRes = checkRouteDrift(missingTable)
  assert.equal(missRes.ok, false)
  assert.match(missRes.error || '', /PROFILE_COLLECTION_ROUTES/)
})

test('supply chain: vendored Node release keys, build-tarball.sh hardening, Dockerfile licenses, and pinned CI images', () => {
  // 1. Vendored Node release keys + FINGERPRINTS integrity
  const fprPath = path.join(KEYS_DIR, 'FINGERPRINTS')
  assert.ok(fs.existsSync(fprPath), 'scripts/node-release-keys/FINGERPRINTS must exist')
  const fprs = fs.readFileSync(fprPath, 'utf8')
    .split(/\r?\n/)
    .map(l => l.trim())
    .filter(l => l && !l.startsWith('#'))
  assert.ok(fprs.length >= 6, 'expected active Node.js release key fingerprints')
  for (const fpr of fprs) {
    assert.match(fpr, /^[0-9A-F]{40}$/, `invalid fingerprint: ${fpr}`)
    const ascPath = path.join(KEYS_DIR, `${fpr}.asc`)
    assert.ok(fs.existsSync(ascPath), `missing vendored key file ${fpr}.asc`)
    const asc = fs.readFileSync(ascPath, 'utf8').trim()
    assert.ok(asc.startsWith('-----BEGIN PGP PUBLIC KEY BLOCK-----'), `${fpr}.asc must be armored PGP public key`)
    assert.ok(asc.endsWith('-----END PGP PUBLIC KEY BLOCK-----'), `${fpr}.asc must close PGP block`)
  }

  // 2. build-tarball.sh hardening checks
  const buildSh = fs.readFileSync(BUILD_TARBALL, 'utf8')
  assert.ok(!buildSh.includes('HERMES_P2P_SKIP_NODE_GPG'), 'GPG bypass hook must be removed')
  assert.ok(buildSh.includes("curl --proto '=https' --tlsv1.2"), 'build-tarball.sh must enforce HTTPS TLS 1.2+')
  assert.ok(buildSh.includes('SHASUMS256.txt.sig'), 'build-tarball.sh must verify detached SHASUMS256.txt.sig')
  assert.ok(buildSh.includes('GNUPGHOME="${WORK}/gnupg"'), 'build-tarball.sh must isolate GNUPGHOME')
  assert.ok(buildSh.includes('VALIDSIG'), 'build-tarball.sh must assert VALIDSIG fingerprint allowlist')
  assert.ok(buildSh.includes('--no-same-owner'), 'build-tarball.sh must extract Node with --no-same-owner')
  assert.ok(buildSh.includes('--owner=0 --group=0 --numeric-owner'), 'build-tarball.sh must normalize tarball ownership')
  assert.ok(buildSh.includes('NODEJS-LICENSE'), 'build-tarball.sh must ship Node LICENSE')
  assert.ok(buildSh.includes('libexec/install.sh'), 'build-tarball.sh must bundle libexec/install.sh')

  // 3. Dockerfile + bundled license notices + vendored Nayuki QR encoder provenance
  const df = fs.readFileSync(DOCKERFILE, 'utf8')
  assert.ok(df.includes('/usr/local/LICENSE'), 'Dockerfile must preserve Node LICENSE')
  assert.ok(df.includes('NODEJS-LICENSE'), 'Dockerfile must copy NODEJS-LICENSE')
  assert.ok(df.includes('COPY --chown=root:root licenses/'), 'Dockerfile must copy licenses/')
  assert.ok(df.includes('qrcodegen-MIT.txt'), 'Dockerfile must verify qrcodegen-MIT.txt')
  assert.ok(df.includes('/opt/hermes-p2p/src/forward.mjs'), 'Dockerfile must syntax-check src/forward.mjs')
  assert.ok(df.includes('/opt/hermes-p2p/src/qrcodegen.mjs'), 'Dockerfile must syntax-check src/qrcodegen.mjs')
  assert.ok(df.includes('/opt/hermes-p2p/src/pairing-link.mjs'), 'Dockerfile must syntax-check src/pairing-link.mjs')
  assert.ok(df.includes('/opt/hermes-p2p/src/qr-render.mjs'), 'Dockerfile must syntax-check src/qr-render.mjs')
  const installSrcForCrit = fs.readFileSync(path.join(REPO, 'install.sh'), 'utf8')
  const forwardCritHits = installSrcForCrit.match(/src\/forward\.mjs/g) || []
  assert.equal(forwardCritHits.length, 3, 'install.sh must list src/forward.mjs in all 3 critical-file lists')
  assert.ok(fs.existsSync(path.join(REPO, 'licenses', 'noise-curve-ed-ISC.txt')), 'noise-curve-ed ISC notice must exist')
  assert.ok(fs.existsSync(path.join(REPO, 'licenses', 'qrcodegen-MIT.txt')), 'qrcodegen MIT notice must exist')
  assert.ok(buildSh.includes('licenses/*'), 'build-tarball.sh must bundle licenses/* (including qrcodegen-MIT.txt)')
  assert.ok(buildSh.includes('src/*.mjs'), 'build-tarball.sh must bundle src/*.mjs (including qrcodegen.mjs)')

  const notices = fs.readFileSync(path.join(REPO, 'THIRD_PARTY_NOTICES'), 'utf8')
  assert.ok(notices.includes('QR-Code-generator'), 'THIRD_PARTY_NOTICES must list Nayuki QR-Code-generator')
  assert.ok(notices.includes('licenses/qrcodegen-MIT.txt'), 'THIRD_PARTY_NOTICES must reference licenses/qrcodegen-MIT.txt')

  const qrVendorSrc = fs.readFileSync(path.join(REPO, 'src', 'qrcodegen.mjs'), 'utf8')
  assert.match(qrVendorSrc, /^\/\/ Upstream URL: https:\/\/raw\.githubusercontent\.com\/nayuki\/QR-Code-generator\/[0-9a-f]{40}\/typescript-javascript\/qrcodegen\.ts$/m)
  assert.match(qrVendorSrc, /^\/\/ Upstream commit: [0-9a-f]{40}$/m)
  assert.match(qrVendorSrc, /^\/\/ Upstream file sha256 \(qrcodegen\.ts\): [0-9a-f]{64}$/m)

  // Verify no new npm dependencies were added (qrcodegen is vendored, zero extra deps)
  const pkg = JSON.parse(fs.readFileSync(path.join(REPO, 'package.json'), 'utf8'))
  assert.deepEqual(Object.keys(pkg.dependencies).sort(), ['b4a', 'hyperdht'])

  // 4. .gitlab-ci.yml static security & digest-pinning audit
  const ci = fs.readFileSync(GITLAB_CI, 'utf8')
  assert.ok(!/systemd-analyze verify[^\n]*\|\|\s*true/.test(ci), 'lint:systemd must not ignore systemd-analyze verify errors')
  assert.ok(ci.includes('lint:ci:'), 'CI must run scripts/ci-check.py in lint stage')
  assert.ok(ci.includes('/usr/bin/python3 scripts/ci-check.py'), 'lint:ci must invoke the interpreter that owns python3-yaml')
  assert.ok(ci.includes('RestartPreventExitStatus=78'), 'lint:systemd must assert RestartPreventExitStatus=78')
  assert.ok(ci.includes('test:busybox:'), 'CI must run BusyBox portability job')
  assert.ok(ci.includes('-f - test/e2e'), 'CI e2e must build ci-e2e from test/e2e context (bypassing root .dockerignore)')
  assert.ok(ci.includes('test/e2e/pair-client.mjs'), 'CI e2e must run committed pair-client.mjs')
  assert.ok(ci.includes('os.networkInterfaces()'), 'CI e2e testnet must resolve real container IPv4 (never 0.0.0.0)')
  assert.ok(!ci.includes("host:'0.0.0.0'") && !ci.includes('host: "0.0.0.0"'), 'CI e2e testnet must not bind 0.0.0.0')
  assert.ok(ci.includes('m.default(10,{host:ip})'), 'CI bridge e2e testnet must start 10 nodes (9 persistent) so cross-IP HyperDHT Nat analysis has >=3 samples')
  assert.ok(ci.includes("m.default(10,{host:'127.0.0.1'})"), 'CI host-net e2e testnet must start 10 nodes (9 persistent) so 0.0.0.0 server + 127.0.0.1 client can holepunch')
  assert.ok(!ci.includes('m.default(3,'), 'CI e2e testnet must not use 3 nodes (only 2 persistent nodes, breaking Nat sampling)')
  assert.ok(ci.includes('when: always'), 'CI e2e artifacts must be preserved with when: always')
  assert.ok(ci.includes('dump_instance_diag'), 'CI e2e job must dump container logs and status JSON on failure')
  assert.ok(ci.includes('(.sidecar.ts // "") > $prev'), 'CI e2e must wait for fresh status.json after reconcile')
  assert.ok(ci.includes('.ws_roundtrip == true'), 'CI e2e must assert real WS frame round trip')
  assert.ok(ci.includes('P2P_EGRESS_LOCK'), 'CI host-network e2e must use dedicated P2P_EGRESS_LOCK chain')
  assert.ok(ci.includes('install_and_verify_chain iptables') && ci.includes('install_and_verify_chain ip6tables'), 'CI host-network e2e must install and verify both iptables and ip6tables chains')
  assert.ok(!/ip6tables[^\n]*\|\|\s*true/.test(ci), 'CI host-network e2e must NEVER ignore ip6tables failures with || true')
  assert.ok(!ci.includes('88.99.3.86') && !ci.includes('142.93.90.113') && !ci.includes('138.68.147.8') && !ci.includes('1.1.1.1'), 'CI egress verification must NEVER probe public hosts or real DHT bootstrap IPs')
  assert.ok(ci.includes('192.0.2.1') && ci.includes('2001:db8::1'), 'CI egress verification must probe non-public RFC 5737 / RFC 3849 TEST-NET addresses')
  assert.ok(ci.includes('host-network egress drop verification failed'), 'CI host-network e2e must verify outbound egress drop before starting stock Hermes')
  assert.ok(ci.includes('e2e-hermes-host'), 'CI must cover host-network stock-Hermes e2e variant')
  assert.ok(ci.includes('.status == "OK"'), 'CI e2e doctor assertion must match OK status string')
  assert.ok(!ci.includes('UPSTREAM_HERMES_REF: "main"'), 'UPSTREAM_HERMES_REF must be pinned instead of floating main')
  assert.ok(!ci.includes('--gid hermes-p2p-ipc-default hermes-p2p-default'), 'lint:systemd must create hermes-p2p-default primary group')
  assert.ok(ci.includes('runuser -u node'), 'CI tests must run as non-root node user')
  assert.ok(ci.includes('tonistiigi/binfmt:latest@sha256:'), 'CI multi-arch builds must register QEMU binfmt')
  assert.ok(ci.includes('docker network create --internal'), 'e2e bridge variant must use --internal network (D19)')
  assert.ok(ci.includes('push-by-digest=true'), 'release must push immutable digest first')
  assert.ok(ci.includes('docker buildx imagetools create'), 'release must move tags only after guard + signing')
  assert.ok(ci.includes('scripts/check-route-drift.py'), 'route-drift CI job must run Python AST script')
  assert.ok(ci.includes('packages/generic/hermes-p2p'), 'release:publish must upload assets to GitLab Generic Package Registry')
  assert.ok(ci.includes('/releases"'), 'release:publish must create GitLab Release download links')

  // Every image variable & matrix image in .gitlab-ci.yml must be pinned by @sha256:<64-hex>
  for (const m of ci.matchAll(/(?:IMAGE:\s*"([^"]+)"|-\s*"((?:node|debian|ubuntu|docker|python|koalaman|tonistiigi|busybox)[^"]+)")/g)) {
    const ref = m[1] || m[2]
    if (ref.includes('REPLACE_IN_CI_VARIABLES')) continue
    assert.match(ref, /@sha256:[0-9a-f]{64}$/, `CI image must be digest-pinned: ${ref}`)
  }
})

test('scripts/ci-check.py: validates real .gitlab-ci.yml with PyYAML + sh -n and rejects YAML errors, unpinned images, ! cmd lines, folded scripts, and python:* + apt python3-yaml mismatches', (t) => {
  const py = findPythonWithYaml()
  if (!py) {
    if (process.env.CI || process.env.GITLAB_CI) {
      assert.fail('PyYAML must be installed in CI to run scripts/ci-check.py')
    }
    t.skip('PyYAML not installed in system python3 (install python3-yaml or set HERMES_P2P_PYTHON_YAML)')
    return
  }

  // 1. Real .gitlab-ci.yml MUST pass cleanly!
  const rReal = spawnSync(py, [CI_CHECK, '--file', GITLAB_CI], { encoding: 'utf8' })
  assert.equal(rReal.status, 0, rReal.stdout + rReal.stderr)
  const doc = JSON.parse(rReal.stdout)
  assert.equal(doc.ok, true)
  assert.ok(doc.jobs >= 12, `expected >= 12 jobs checked, got ${doc.jobs}`)
  assert.ok(doc.images_checked >= 20, `expected >= 20 images checked, got ${doc.images_checked}`)
  assert.ok(doc.script_blocks_checked >= 30, `expected >= 30 script blocks checked, got ${doc.script_blocks_checked}`)
  assert.deepEqual(doc.errors, [])

  const tmp = mkTempDir('p2p-cicheck-')
  try {
    // 2. Rejects invalid YAML (unquoted colon in plain scalar)
    const badYaml = path.join(tmp, 'bad-yaml.yml')
    fs.writeFileSync(badYaml, 'job:\n  image: "node:26@sha256:' + 'a'.repeat(64) + '"\n  script:\n    - echo ok || {\n        echo "ERROR: bad: colon"\n      }\n')
    const rBadYaml = spawnSync(py, [CI_CHECK, '--file', badYaml], { encoding: 'utf8' })
    assert.equal(rBadYaml.status, 1)
    assert.match(rBadYaml.stdout, /YAML parse error/)

    // 3. Rejects unpinned image
    const unpinned = path.join(tmp, 'unpinned.yml')
    fs.writeFileSync(unpinned, 'job:\n  image: "node:26-trixie-slim"\n  script:\n    - echo ok\n')
    const rUnp = spawnSync(py, [CI_CHECK, '--file', unpinned], { encoding: 'utf8' })
    assert.equal(rUnp.status, 1)
    assert.match(rUnp.stdout, /not pinned by @sha256/)

    // 4. Rejects `! cmd` line (ignored by set -e in CI scripts)
    const bang = path.join(tmp, 'bang.yml')
    fs.writeFileSync(bang, 'job:\n  image: "node:26@sha256:' + 'a'.repeat(64) + '"\n  script:\n    - "! grep -q foo bar"\n')
    const rBang = spawnSync(py, [CI_CHECK, '--file', bang], { encoding: 'utf8' })
    assert.equal(rBang.status, 1)
    assert.match(rBang.stdout, /never fails under set -e/)

    // 5. Rejects YAML-folded test commands
    const folded = path.join(tmp, 'folded.yml')
    fs.writeFileSync(folded, "job:\n  image: \"node:26@sha256:" + 'a'.repeat(64) + "\"\n  script:\n    - sh -eu -c '\n        node src/server.mjs --smoke-test\n        node --test test/\n      '\n")
    const rFolded = spawnSync(py, [CI_CHECK, '--file', folded], { encoding: 'utf8' })
    assert.equal(rFolded.status, 1)
    assert.match(rFolded.stdout, /YAML-folded/)

    // 6. Rejects broken shell syntax (`sh -n`)
    const badSh = path.join(tmp, 'bad-sh.yml')
    fs.writeFileSync(badSh, 'job:\n  image: "node:26@sha256:' + 'a'.repeat(64) + '"\n  script:\n    - "if true; then echo oops"\n')
    const rBadSh = spawnSync(py, [CI_CHECK, '--file', badSh], { encoding: 'utf8' })
    assert.equal(rBadSh.status, 1)
    assert.match(rBadSh.stdout, /failed `sh -n`/)

    // 7. Rejects python:* image + apt-get install python3-yaml + bare python3
    const badPy = path.join(tmp, 'bad-py.yml')
    fs.writeFileSync(badPy, 'lint:\n  image: "python:3.13-slim@sha256:' + 'a'.repeat(64) + '"\n  script:\n    - apt-get update && apt-get install -y python3-yaml\n    - python3 scripts/ci-check.py\n')
    const rBadPy = spawnSync(py, [CI_CHECK, '--file', badPy], { encoding: 'utf8' })
    assert.equal(rBadPy.status, 1)
    assert.match(rBadPy.stdout, /invisible to \/usr\/local\/bin\/python3/)
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('CI Variant B host-network egress isolation (codex 3 / claude 2 / agy 1): atomic ACCEPT-before-DROP order for iptables & ip6tables, fail-closed on missing/failing ip6tables', () => {
  const ci = fs.readFileSync(GITLAB_CI, 'utf8')
  const startMarker = 'docker run --rm --network host --cap-add NET_ADMIN --entrypoint sh "$DOCKER_DIND_IMAGE" -eu -c \''
  const startIdx = ci.indexOf(startMarker)
  assert.ok(startIdx > 0, 'Variant B egress firewall command must exist in .gitlab-ci.yml')
  const endIdx = ci.indexOf('\n      # Verify the egress drop', startIdx)
  assert.ok(endIdx > startIdx, 'Variant B egress verification comment must follow firewall command')
  const firewallCmd = ci.slice(startIdx, endIdx)

  const tmp = mkTempDir('p2p-ci-egress-')
  try {
    // Stub `docker` that forwards `sh -eu -c <innerScript>` directly to /bin/sh so we test the exact
    // quoting and inner shell logic from .gitlab-ci.yml verbatim without launching any container!
    const writeTableStub = (dir, name, stateFile, logFile) => {
      const p = path.join(dir, name)
      fs.writeFileSync(p, `#!/usr/bin/env node
import fs from 'node:fs'
const args = process.argv.slice(2)
fs.appendFileSync(${JSON.stringify(logFile)}, JSON.stringify([${JSON.stringify(name)}, ...args]) + '\\n')
const cfg = JSON.parse(fs.readFileSync(${JSON.stringify(stateFile)}, 'utf8'))
const failKey = ${JSON.stringify(name)}
if (cfg.failAll?.[failKey]) { console.error(failKey + ': simulated failure'); process.exit(1) }
if (cfg.failOn?.[failKey] && args.includes(cfg.failOn[failKey])) { console.error(failKey + ': simulated rule failure'); process.exit(1) }
cfg.chains = cfg.chains || {}
cfg.chains[failKey] = cfg.chains[failKey] || { OUTPUT: [] }
const chains = cfg.chains[failKey]
if (args[0] === '-N') {
  const ch = args[1]
  if (chains[ch]) { console.error('Chain already exists'); process.exit(1) }
  chains[ch] = []
  fs.writeFileSync(${JSON.stringify(stateFile)}, JSON.stringify(cfg, null, 2))
  process.exit(0)
}
if (args[0] === '-F') {
  chains[args[1]] = []
  fs.writeFileSync(${JSON.stringify(stateFile)}, JSON.stringify(cfg, null, 2))
  process.exit(0)
}
if (args[0] === '-A') {
  const ch = args[1]
  chains[ch] = chains[ch] || []
  chains[ch].push('-A ' + ch + ' ' + args.slice(2).join(' '))
  fs.writeFileSync(${JSON.stringify(stateFile)}, JSON.stringify(cfg, null, 2))
  process.exit(0)
}
if (args[0] === '-C') {
  const ch = args[1]
  const rule = '-A ' + ch + ' ' + args.slice(2).join(' ')
  process.exit((chains[ch] || []).includes(rule) ? 0 : 1)
}
if (args[0] === '-I') {
  const ch = args[1]
  const idx = Math.max(0, Number(args[2]) - 1)
  const rule = '-A ' + ch + ' ' + args.slice(3).join(' ')
  chains[ch] = chains[ch] || []
  chains[ch].splice(idx, 0, rule)
  fs.writeFileSync(${JSON.stringify(stateFile)}, JSON.stringify(cfg, null, 2))
  process.exit(0)
}
if (args[0] === '-S') {
  const ch = args[1]
  if (cfg.corruptOrder?.[failKey] && ch === 'P2P_EGRESS_LOCK') {
    console.log('-N P2P_EGRESS_LOCK')
    console.log('-A P2P_EGRESS_LOCK -j DROP')
    console.log('-A P2P_EGRESS_LOCK -o lo -j ACCEPT')
    process.exit(0)
  }
  console.log(ch === 'OUTPUT' ? '-P OUTPUT ACCEPT' : '-N ' + ch)
  for (const r of (chains[ch] || [])) console.log(r)
  process.exit(0)
}
process.exit(0)
`, { mode: 0o755 })
      fs.chmodSync(p, 0o755)
      return p
    }

    const runScenario = (label, { includeIp6tables = true, failAll = {}, failOn = {}, corruptOrder = {} } = {}) => {
      const sDir = path.join(tmp, label)
      const sBin = path.join(sDir, 'bin')
      fs.mkdirSync(sBin, { recursive: true, mode: 0o755 })
      const stateFile = path.join(sDir, 'state.json')
      const logFile = path.join(sDir, 'calls.log')
      fs.writeFileSync(stateFile, JSON.stringify({ failAll, failOn, corruptOrder, chains: {} }, null, 2))
      fs.writeFileSync(logFile, '')

      writeTableStub(sBin, 'iptables', stateFile, logFile)
      if (includeIp6tables) writeTableStub(sBin, 'ip6tables', stateFile, logFile)
      // Symlink standard utilities except iptables/ip6tables so missing ip6tables really is absent from PATH!
      for (const util of ['sh', 'awk', 'cat', 'echo', 'printf', 'env']) {
        const which = spawnSync('/bin/sh', ['-c', `command -v ${util}`], { encoding: 'utf8' }).stdout.trim()
        if (which && fs.existsSync(which)) {
          try { fs.symlinkSync(which, path.join(sBin, util)) } catch {}
        }
      }
      const nodeDir = path.dirname(process.execPath)
      try { fs.symlinkSync(process.execPath, path.join(sBin, 'node')) } catch {}
      const dockerStub = path.join(sBin, 'docker')
      fs.writeFileSync(dockerStub, `#!/usr/bin/env node
import { spawnSync } from 'node:child_process'
const args = process.argv.slice(2)
const cIdx = args.indexOf('-c')
if (cIdx < 0 || !args[cIdx + 1]) process.exit(2)
const r = spawnSync('/bin/sh', ['-eu', '-c', args[cIdx + 1]], { stdio: 'inherit', env: process.env })
process.exit(r.status === null ? 1 : r.status)
`, { mode: 0o755 })
      fs.chmodSync(dockerStub, 0o755)

      const res = spawnSync('/bin/sh', ['-eu', '-c', firewallCmd], {
        encoding: 'utf8',
        env: cleanTestEnv({
          PATH: `${sBin}:${nodeDir}`,
          DOCKER_DIND_IMAGE: 'stub-dind'
        })
      })
      const calls = fs.readFileSync(logFile, 'utf8').trim().split('\n').filter(Boolean).map(l => JSON.parse(l))
      const finalState = JSON.parse(fs.readFileSync(stateFile, 'utf8'))
      return { res, calls, finalState }
    }

    // 1. Happy path: both iptables & ip6tables install ACCEPT rules first, DROP last, and jump OUTPUT atomically at the end!
    const okRun = runScenario('ok')
    assert.equal(okRun.res.status, 0, okRun.res.stdout + okRun.res.stderr)
    // Fail-closed rule (codex r5): any kernel IPv6 stack => the IPv6 lock is mandatory; aggregate
    // disable_ipv6 sysctls and the zero-size /proc/net/if_inet6 can never waive it.
    const ipv6EnabledHere = fs.existsSync('/proc/sys/net/ipv6')
    const expectedTools = ipv6EnabledHere ? ['iptables', 'ip6tables'] : ['iptables']
    for (const tool of expectedTools) {
      const chain = okRun.finalState.chains[tool]?.P2P_EGRESS_LOCK || []
      const output = okRun.finalState.chains[tool]?.OUTPUT || []
      assert.equal(output[0], '-A OUTPUT -j P2P_EGRESS_LOCK', `${tool} OUTPUT rule 1 must jump to P2P_EGRESS_LOCK`)
      assert.equal(chain[chain.length - 1], '-A P2P_EGRESS_LOCK -j DROP', `${tool} DROP must be the final rule`)
      const dropIdx = chain.indexOf('-A P2P_EGRESS_LOCK -j DROP')
      const loIdx = chain.indexOf('-A P2P_EGRESS_LOCK -o lo -j ACCEPT')
      const docker0Idx = chain.indexOf('-A P2P_EGRESS_LOCK -o docker0 -j ACCEPT')
      const brIdx = chain.indexOf('-A P2P_EGRESS_LOCK -o br-+ -j ACCEPT')
      assert.ok(loIdx >= 0 && loIdx < dropIdx, `${tool} loopback ACCEPT must precede DROP`)
      assert.ok(docker0Idx >= 0 && docker0Idx < dropIdx, `${tool} docker0 ACCEPT must precede DROP`)
      assert.ok(brIdx >= 0 && brIdx < dropIdx, `${tool} br-+ ACCEPT must precede DROP`)

      // Verify exact chronological call order: OUTPUT jump ONLY happens AFTER DROP rule is appended!
      const toolCalls = okRun.calls.filter(c => c[0] === tool)
      const dropCallIdx = toolCalls.findIndex(c => c[1] === '-A' && c[2] === 'P2P_EGRESS_LOCK' && c.includes('DROP'))
      const jumpCallIdx = toolCalls.findIndex(c => c[1] === '-I' && c[2] === 'OUTPUT' && c.includes('P2P_EGRESS_LOCK'))
      assert.ok(dropCallIdx > 0 && jumpCallIdx > dropCallIdx, `${tool} must populate full chain before atomic OUTPUT jump`)
    }

    // 2. If iptables fails mid-chain (e.g. conntrack unavailable), script fails AND NEVER installs OUTPUT jump (no dockerd blackout)!
    const v4Fail = runScenario('v4-conntrack-fail', { failOn: { iptables: 'conntrack' } })
    assert.notEqual(v4Fail.res.status, 0, 'mid-chain iptables failure must fail closed')
    assert.deepEqual(v4Fail.finalState.chains.iptables?.OUTPUT || [], [], 'failed iptables chain build must NEVER jump OUTPUT')

    // 3. Reversed rule order reported by iptables -S fails verification!
    const badOrder = runScenario('v4-bad-order', { corruptOrder: { iptables: true } })
    assert.notEqual(badOrder.res.status, 0, 'DROP-before-ACCEPT rule order must fail verification')
    assert.match(badOrder.res.stderr, /rule order invalid/)

    // 4. When IPv6 is enabled: missing ip6tables OR failing ip6tables MUST fail closed (Codex 3 / Claude 2)!
    if (ipv6EnabledHere) {
      const noV6 = runScenario('missing-ip6tables', { includeIp6tables: false })
      assert.notEqual(noV6.res.status, 0, 'missing ip6tables while the kernel has IPv6 must fail closed')
      assert.match(noV6.res.stderr, /ip6tables is unavailable/)

      const v6FailAll = runScenario('fail-ip6tables-all', { failAll: { ip6tables: true } })
      assert.notEqual(v6FailAll.res.status, 0, 'failing ip6tables must fail closed (never swallowed by || true)')

      const v6FailRule = runScenario('fail-ip6tables-conntrack', { failOn: { ip6tables: 'conntrack' } })
      assert.notEqual(v6FailRule.res.status, 0, 'mid-chain ip6tables failure must fail closed')
      assert.deepEqual(v6FailRule.finalState.chains.ip6tables?.OUTPUT || [], [], 'failed ip6tables chain build must NEVER jump OUTPUT')
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('GitHub release workflow (.github/workflows/release-image.yml): split build/publish jobs, SHA pins, least-privilege permissions, atomic/idempotent publish with mocked gh', (t) => {
  const wfRaw = fs.readFileSync(GITHUB_RELEASE_WF, 'utf8')
  const py = findPythonWithYaml()
  if (!py) {
    if (process.env.CI || process.env.GITLAB_CI) {
      assert.fail('PyYAML must be installed in CI to validate .github/workflows/release-image.yml')
    }
    t.skip('PyYAML not installed (set HERMES_P2P_PYTHON_YAML)')
    return
  }

  const rParse = spawnSync(py, [
    '-c',
    'import json, sys, yaml; print(json.dumps(yaml.safe_load(open(sys.argv[1], encoding="utf-8"))))',
    GITHUB_RELEASE_WF
  ], { encoding: 'utf8' })
  assert.equal(rParse.status, 0, rParse.stderr)
  const wf = JSON.parse(rParse.stdout)

  // Public workflow carries neutral public comments and summary text
  assert.equal(/GitLab \(private\)|source of truth/i.test(wfRaw), false, 'release-image.yml must not reference private infra')
  assert.ok(wfRaw.includes('Pinned image reference (the immutable digest for deployments):'), 'image job summary must use neutral public phrasing')

  // Least-privilege permissions & strict build/signing separation
  assert.deepEqual(wf.permissions, { contents: 'read' })
  assert.ok(wf.jobs?.image && wf.jobs?.['release-build'] && wf.jobs?.['release-publish'], 'workflow must define image, release-build, and release-publish jobs')
  assert.equal(wf.jobs.release, undefined, 'combined release job must be split into release-build and release-publish')

  assert.equal(wf.jobs.image.permissions?.contents, 'read')
  assert.equal(wf.jobs.image.permissions?.packages, 'write')
  assert.equal(wf.jobs.image.permissions?.['id-token'], 'write')
  assert.ok(wf.jobs.image.outputs?.image && wf.jobs.image.outputs?.digest, 'image job must expose image and digest outputs')

  const buildJob = wf.jobs['release-build']
  const buildNeeds = Array.isArray(buildJob.needs) ? buildJob.needs : [buildJob.needs]
  assert.ok(buildNeeds.includes('image'), 'release-build must need image')
  assert.deepEqual(buildJob.permissions, { contents: 'read' }, 'release-build must be read-only with no id-token')

  const pubJob = wf.jobs['release-publish']
  const pubNeeds = Array.isArray(pubJob.needs) ? pubJob.needs : [pubJob.needs]
  assert.ok(pubNeeds.includes('image') && pubNeeds.includes('release-build'), 'release-publish must need image and release-build')
  assert.deepEqual(pubJob.permissions, { contents: 'write', 'id-token': 'write' }, 'release-publish owns contents: write and id-token: write')
  assert.equal(pubJob.concurrency?.group, 'release-publish', 'release-publish must serialize publication across all tags via a non-tag concurrency group')
  assert.equal(pubJob.concurrency?.['cancel-in-progress'], false, 'release-publish concurrency must set cancel-in-progress: false')
  assert.equal(pubJob.concurrency.group.includes('ref'), false, 'release-publish concurrency group must not be per-tag')

  // Hardening across all jobs: full 40-hex SHA action pins, persist-credentials: false, zero ${{ }} inside run blocks
  for (const [jobName, job] of Object.entries(wf.jobs)) {
    for (const step of (job.steps || [])) {
      if (step.uses) {
        assert.match(step.uses, /^[^@]+@[0-9a-f]{40}$/, `${jobName}: action must be pinned by full 40-hex SHA: ${step.uses}`)
        if (step.uses.startsWith('actions/checkout@')) {
          assert.equal(step.with?.['persist-credentials'], false, `${jobName}: checkout must set persist-credentials: false`)
        }
      }
      if (typeof step.run === 'string') {
        assert.equal(step.run.includes('${{'), false, `${jobName}/${step.name || 'step'}: must not interpolate \${{ }} inside run`)
        const rBash = spawnSync('bash', ['-n'], { input: step.run + '\n', encoding: 'utf8' })
        assert.equal(rBash.status, 0, `${jobName}/${step.name || 'step'} failed bash -n: ${rBash.stderr}`)
      }
    }
  }

  // release-build contract: pinned setup-node from single-source build-tarball.sh, renders, builds, uploads artifact; NEVER signs or publishes
  const buildUses = buildJob.steps.filter(s => s.uses).map(s => s.uses)
  const buildRuns = buildJob.steps.filter(s => typeof s.run === 'string').map(s => s.run).join('\n')
  assert.ok(buildUses.some(u => u.startsWith('actions/setup-node@')), 'release-build must use SHA-pinned actions/setup-node')
  assert.ok(buildUses.some(u => u.startsWith('actions/upload-artifact@')), 'release-build must upload artifacts via SHA-pinned actions/upload-artifact')
  assert.equal(buildUses.some(u => u.startsWith('sigstore/cosign-installer@')), false, 'release-build must never install cosign')
  assert.ok(buildRuns.includes('scripts/build-tarball.sh'), 'release-build must read NODE_VERSION from and invoke scripts/build-tarball.sh')
  assert.ok(buildRuns.includes('scripts/release-vars.sh'), 'release-build must render with scripts/release-vars.sh')
  assert.ok(buildRuns.includes('--check-no-placeholders'), 'release-build must run D18 placeholder guard')
  assert.ok(buildRuns.includes('scripts/build-tarball.sh --version "$VER" --arch amd64'), 'release-build must build amd64 tarball')
  assert.ok(buildRuns.includes('scripts/build-tarball.sh --version "$VER" --arch arm64'), 'release-build must build arm64 tarball')
  assert.equal(buildRuns.includes('--node-version'), false, 'release-build must not hardcode --node-version')
  assert.ok(buildRuns.includes('sha256sum --strict -c SHA256SUMS'), 'release-build must self-check SHA256SUMS with --strict')
  assert.equal(buildRuns.includes('cosign '), false, 'release-build must never run cosign')
  assert.equal(buildRuns.includes('gh release'), false, 'release-build must never call gh release')

  // release-publish contract: downloads artifact, never checks out or runs npm/repo scripts, verifies SHA256SUMS, signs, verifies, publishes atomically
  const pubUses = pubJob.steps.filter(s => s.uses).map(s => s.uses)
  const pubRuns = pubJob.steps.filter(s => typeof s.run === 'string').map(s => s.run).join('\n')
  assert.ok(pubUses.some(u => u.startsWith('actions/download-artifact@')), 'release-publish must download artifacts via SHA-pinned actions/download-artifact')
  assert.ok(pubUses.some(u => u.startsWith('sigstore/cosign-installer@')), 'release-publish must install cosign via SHA-pinned action')
  assert.equal(pubUses.some(u => u.startsWith('actions/checkout@')), false, 'release-publish must never checkout repo code')
  assert.equal(pubRuns.includes('npm '), false, 'release-publish must never invoke npm')
  assert.equal(pubRuns.includes('scripts/'), false, 'release-publish must never execute repo scripts')
  assert.ok(pubRuns.includes('sha256sum --strict -c SHA256SUMS'), 'release-publish must verify SHA256SUMS with --strict before signing')
  assert.ok(pubRuns.includes('https://token.actions.githubusercontent.com'), 'release-publish must pin GitHub Actions OIDC issuer')
  assert.ok(pubRuns.includes('release-image\\\\.yml@refs/tags/v'), 'release-publish must anchor cosign identity regexp to release-image.yml@refs/tags/v')
  assert.ok(pubRuns.includes('cosign sign-blob --yes --bundle dist/SHA256SUMS.sigstore.json dist/SHA256SUMS'))
  assert.ok(pubRuns.includes('cosign verify-blob'), 'release-publish must verify SHA256SUMS.sigstore.json in-job')
  assert.ok(pubRuns.includes('--draft=false'), 'release-publish must publish draft atomically via --draft=false')
  assert.ok(pubRuns.includes('--latest='), 'release-publish must explicitly set --latest for prereleases and backports')
  assert.equal(pubRuns.includes('--clobber'), false, 'release-publish must never clobber individual assets')
  for (const asset of [
    'dist/hermes-p2p-v${VER}-linux-amd64.tar.gz',
    'dist/hermes-p2p-v${VER}-linux-arm64.tar.gz',
    'dist/install.sh',
    'dist/compose.p2p.yml',
    'dist/README.md',
    'dist/THIRD_PARTY_NOTICES',
    'dist/SHA256SUMS',
    'dist/SHA256SUMS.sigstore.json'
  ]) {
    assert.ok(pubRuns.includes(asset), `release-publish must upload ${asset}`)
  }

  // Every uses: line carries a version tag comment
  for (const line of wfRaw.split('\n')) {
    if (/^\s*-?\s*uses:\s*/.test(line)) {
      assert.match(line, /@[0-9a-f]{40}\s+#\s*v[0-9]+\.[0-9]+\.[0-9]+/, `uses line must include full SHA + tag comment: ${line}`)
    }
  }

  // Behavioral test of the exact "Verify downloaded artifacts" and "Publish GitHub Release" steps:
  // covers strict SHA256SUMS manifest validation (including codex's malformed-manifest repro),
  // fresh runs (prerelease, first stable, backport, newer stable), concurrent-release latest
  // interleaving, draft re-run, published complete/mismatched re-runs, and gh API failure.
  const verifyStep = pubJob.steps.find(s => s.name === 'Verify downloaded artifacts')
  assert.ok(verifyStep && typeof verifyStep.run === 'string', 'Verify downloaded artifacts step must exist')
  const publishStep = pubJob.steps.find(s => s.name === 'Publish GitHub Release')
  assert.ok(publishStep && typeof publishStep.run === 'string', 'Publish GitHub Release step must exist')

  const tmp = mkTempDir('p2p-gh-pub-')
  try {
    // Behavioral verification of "Verify downloaded artifacts" step before signing
    const verifyVer = '1.2.3'
    const checksummedNames = [
      `hermes-p2p-v${verifyVer}-linux-amd64.tar.gz`,
      `hermes-p2p-v${verifyVer}-linux-arm64.tar.gz`,
      'install.sh',
      'compose.p2p.yml',
      'THIRD_PARTY_NOTICES'
    ]
    const fixtureBytes = Buffer.from('fixture\n')
    const fixtureDigest = crypto.createHash('sha256').update(fixtureBytes).digest('hex')
    const runVerifyCase = (label, sha256sumsContent, { mutateDist } = {}) => {
      const vDir = path.join(tmp, `verify-${label}`)
      const distDir = path.join(vDir, 'dist')
      fs.mkdirSync(distDir, { recursive: true })
      for (const name of [...checksummedNames, 'README.md']) {
        fs.writeFileSync(path.join(distDir, name), fixtureBytes)
      }
      fs.writeFileSync(path.join(distDir, 'SHA256SUMS'), sha256sumsContent)
      if (mutateDist) mutateDist(distDir)
      return spawnSync('bash', ['-euo', 'pipefail', '-c', verifyStep.run], {
        cwd: vDir,
        encoding: 'utf8',
        env: cleanTestEnv({
          PATH: '/usr/local/bin:/usr/bin:/bin',
          VER: verifyVer
        })
      })
    }

    const validManifest = checksummedNames.map(n => `${fixtureDigest}  ${n}\n`).join('')
    const rVerifyOk = runVerifyCase('valid', validManifest)
    assert.equal(rVerifyOk.status, 0, rVerifyOk.stdout + rVerifyOk.stderr)

    // Codex malformed-manifest repro: 1 valid checksum line + 4 INVALID checksum lines MUST fail closed!
    const codexMalformed = checksummedNames.map((n, i) => `${i === 0 ? fixtureDigest : 'INVALID'}  ${n}\n`).join('')
    const rVerifyMalformed = runVerifyCase('codex-malformed', codexMalformed)
    assert.notEqual(rVerifyMalformed.status, 0, 'malformed SHA256SUMS with INVALID checksums must fail before signing')
    assert.match(rVerifyMalformed.stderr, /malformed dist\/SHA256SUMS/)

    // Additional malformed / duplicate / extra-line manifest cases must all fail closed
    const badManifestCases = [
      ['extra-blank-line', validManifest + '\n'],
      ['extra-comment-line', validManifest + '# comment\n'],
      ['extra-valid-file', validManifest + `${fixtureDigest}  README.md\n`],
      ['duplicate-extra-line', validManifest + `${fixtureDigest}  install.sh\n`],
      ['duplicate-replacing-file', checksummedNames.map((n, i) => `${fixtureDigest}  ${i === 4 ? 'install.sh' : n}\n`).join('')],
      ['binary-star-marker', checksummedNames.map((n, i) => `${fixtureDigest} ${i === 0 ? '*' : ' '}${n}\n`).join('')],
      ['single-space-sep', checksummedNames.map((n, i) => `${fixtureDigest}${i === 0 ? ' ' : '  '}${n}\n`).join('')],
      ['uppercase-hex', checksummedNames.map((n, i) => `${i === 0 ? fixtureDigest.toUpperCase() : fixtureDigest}  ${n}\n`).join('')],
      ['trailing-space', checksummedNames.map((n, i) => `${fixtureDigest}  ${n}${i === 0 ? ' ' : ''}\n`).join('')],
      ['crlf', validManifest.replace(/\n/g, '\r\n')],
      ['missing-trailing-nl', validManifest.slice(0, -1)],
      ['missing-entry', checksummedNames.slice(0, 4).map(n => `${fixtureDigest}  ${n}\n`).join('')]
    ]
    for (const [caseName, manifest] of badManifestCases) {
      const rBadMan = runVerifyCase(caseName, manifest)
      assert.notEqual(rBadMan.status, 0, `Verify downloaded artifacts must reject ${caseName} SHA256SUMS`)
    }

    // Valid manifest format with corrupted artifact bytes must fail sha256sum --strict -c
    const rVerifyTampered = runVerifyCase('tampered-file', validManifest, {
      mutateDist: (distDir) => fs.writeFileSync(path.join(distDir, 'install.sh'), 'tampered\n')
    })
    assert.notEqual(rVerifyTampered.status, 0, 'corrupted artifact bytes must fail sha256sum --strict -c')

    const runPublishScenario = (label, { tag, initialTagRelease = null, latestReleaseTag = null, onUploadLatestTag = null, viewError = null }) => {
      const sDir = path.join(tmp, label)
      const distDir = path.join(sDir, 'dist')
      const binDir = path.join(sDir, 'bin')
      fs.mkdirSync(distDir, { recursive: true })
      fs.mkdirSync(binDir, { recursive: true })
      const ver = tag.replace(/^v/, '')
      const expectedFiles = [
        `hermes-p2p-v${ver}-linux-amd64.tar.gz`,
        `hermes-p2p-v${ver}-linux-arm64.tar.gz`,
        'install.sh',
        'compose.p2p.yml',
        'README.md',
        'THIRD_PARTY_NOTICES',
        'SHA256SUMS',
        'SHA256SUMS.sigstore.json'
      ]
      for (const f of expectedFiles) fs.writeFileSync(path.join(distDir, f), `content:${f}\n`)

      const stateFile = path.join(sDir, 'gh-state.json')
      const callsFile = path.join(sDir, 'gh-calls.log')
      const summaryFile = path.join(sDir, 'summary.md')
      fs.writeFileSync(stateFile, JSON.stringify({
        tagRelease: initialTagRelease,
        latestReleaseTag,
        onUploadLatestTag,
        viewError
      }))
      fs.writeFileSync(callsFile, '')
      fs.writeFileSync(summaryFile, '')

      const ghStub = path.join(binDir, 'gh')
      fs.writeFileSync(ghStub, `#!/usr/bin/env node
import fs from 'node:fs'
import path from 'node:path'
const args = process.argv.slice(2)
fs.appendFileSync(${JSON.stringify(callsFile)}, JSON.stringify(args) + '\\n')
const st = JSON.parse(fs.readFileSync(${JSON.stringify(stateFile)}, 'utf8'))
const save = () => fs.writeFileSync(${JSON.stringify(stateFile)}, JSON.stringify(st))

if (args[0] !== 'release') { console.error('unexpected gh command: ' + args.join(' ')); process.exit(2) }
const sub = args[1]

if (sub === 'view') {
  if (st.viewError) { console.error(st.viewError); process.exit(1) }
  const firstArg = args[2]
  if (!firstArg || firstArg.startsWith('--')) {
    if (!st.latestReleaseTag) { console.error('release not found'); process.exit(1) }
    console.log(JSON.stringify({ tagName: st.latestReleaseTag }))
    process.exit(0)
  }
  if (!st.tagRelease || st.tagRelease.tagName !== firstArg) {
    console.error('release not found')
    process.exit(1)
  }
  console.log(JSON.stringify({ isDraft: st.tagRelease.isDraft, assets: st.tagRelease.assets || [] }))
  process.exit(0)
}

if (sub === 'delete') {
  const tagArg = args[2]
  if (!args.includes('--yes')) { console.error('delete missing --yes'); process.exit(2) }
  if (args.includes('--cleanup-tag')) { console.error('delete must never pass --cleanup-tag'); process.exit(2) }
  if (!st.tagRelease || st.tagRelease.tagName !== tagArg) { console.error('release not found'); process.exit(1) }
  st.tagRelease = null
  save()
  process.exit(0)
}

if (sub === 'create') {
  const tagArg = args[2]
  if (st.tagRelease) { console.error('release already exists'); process.exit(1) }
  if (!args.includes('--draft')) { console.error('create must use --draft'); process.exit(2) }
  if (!args.includes('--verify-tag')) { console.error('create must use --verify-tag'); process.exit(2) }
  st.tagRelease = {
    tagName: tagArg,
    isDraft: true,
    isPrerelease: args.includes('--prerelease'),
    isLatest: args.includes('--latest=false') ? false : null,
    assets: []
  }
  save()
  process.exit(0)
}

if (sub === 'upload') {
  const tagArg = args[2]
  if (args.includes('--clobber')) { console.error('upload must never pass --clobber'); process.exit(2) }
  if (!st.tagRelease || st.tagRelease.tagName !== tagArg || !st.tagRelease.isDraft) {
    console.error('upload requires an existing draft release'); process.exit(1)
  }
  for (const p of args.slice(3)) {
    if (!fs.existsSync(p)) { console.error('missing asset file: ' + p); process.exit(1) }
    st.tagRelease.assets.push({ name: path.basename(p) })
  }
  if (st.onUploadLatestTag) {
    // Simulate a concurrent release finishing while this run uploads assets.
    st.latestReleaseTag = st.onUploadLatestTag
  }
  save()
  process.exit(0)
}

if (sub === 'edit') {
  const tagArg = args[2]
  if (!st.tagRelease || st.tagRelease.tagName !== tagArg) { console.error('release not found'); process.exit(1) }
  if (args.includes('--draft=false')) st.tagRelease.isDraft = false
  if (args.includes('--prerelease')) st.tagRelease.isPrerelease = true
  if (args.includes('--latest=true')) {
    st.tagRelease.isLatest = true
    st.latestReleaseTag = tagArg
  }
  if (args.includes('--latest=false')) st.tagRelease.isLatest = false
  save()
  process.exit(0)
}

console.error('unhandled gh release subcommand: ' + sub)
process.exit(2)
`, { mode: 0o755 })

      const res = spawnSync('bash', ['-euo', 'pipefail', '-c', publishStep.run], {
        cwd: sDir,
        encoding: 'utf8',
        env: cleanTestEnv({
          PATH: `${binDir}:${path.dirname(process.execPath)}:/usr/local/bin:/usr/bin:/bin`,
          GH_TOKEN: 'stub-token',
          GH_REPO: 'angelos-chat/hermes-p2p',
          GITHUB_REPOSITORY: 'angelos-chat/hermes-p2p',
          GITHUB_STEP_SUMMARY: summaryFile,
          REF_TAG: tag,
          VER: ver,
          PINNED_IMAGE: 'ghcr.io/angelos-chat/hermes-p2p@sha256:' + 'c'.repeat(64),
          COSIGN_ISSUER: 'https://token.actions.githubusercontent.com',
          COSIGN_ID_RE: '^https://github\\.com/angelos-chat/hermes-p2p/\\.github/workflows/release-image\\.yml@refs/tags/v.*$'
        })
      })
      const calls = fs.readFileSync(callsFile, 'utf8').trim().split('\n').filter(Boolean).map(l => JSON.parse(l))
      const finalState = JSON.parse(fs.readFileSync(stateFile, 'utf8'))
      const summary = fs.readFileSync(summaryFile, 'utf8')
      return { res, calls, finalState, summary, expectedFiles }
    }

    // 1. Fresh prerelease run: creates draft with --prerelease --latest=false, uploads all 8 assets, publishes with --draft=false --latest=false
    const freshRc = runPublishScenario('fresh-rc', { tag: 'v1.0.0-rc.3' })
    assert.equal(freshRc.res.status, 0, freshRc.res.stdout + freshRc.res.stderr)
    assert.deepEqual(freshRc.calls.map(c => c[1]), ['view', 'create', 'upload', 'edit'])
    assert.ok(freshRc.calls[1].includes('--draft') && freshRc.calls[1].includes('--prerelease') && freshRc.calls[1].includes('--latest=false'))
    assert.equal(freshRc.calls[2].slice(3).length, 8)
    assert.ok(freshRc.calls[3].includes('--draft=false') && freshRc.calls[3].includes('--latest=false') && freshRc.calls[3].includes('--prerelease'))
    assert.equal(freshRc.finalState.tagRelease.isDraft, false)
    assert.equal(freshRc.finalState.tagRelease.isLatest, false)
    assert.deepEqual(freshRc.finalState.tagRelease.assets.map(a => a.name).sort(), [...freshRc.expectedFiles].sort())

    // 2. Fresh first stable release: creates draft with --latest=false, uploads, reads latest right before edit, publishes with --latest=true
    const freshStable = runPublishScenario('fresh-stable', { tag: 'v1.0.0', latestReleaseTag: null })
    assert.equal(freshStable.res.status, 0, freshStable.res.stdout + freshStable.res.stderr)
    assert.deepEqual(freshStable.calls.map(c => c[1]), ['view', 'create', 'upload', 'view', 'edit'])
    assert.equal(freshStable.calls[1].includes('--prerelease'), false)
    assert.ok(freshStable.calls[1].includes('--latest=false'), 'draft creation must always pass --latest=false')
    assert.ok(freshStable.calls[4].includes('--draft=false') && freshStable.calls[4].includes('--latest=true'))
    assert.equal(freshStable.finalState.tagRelease.isLatest, true)
    assert.equal(freshStable.finalState.latestReleaseTag, 'v1.0.0')

    // 3. Backport stable release older than current latest (v1.0.5 < v1.1.0) -> --latest=false
    const backport = runPublishScenario('backport', { tag: 'v1.0.5', latestReleaseTag: 'v1.1.0' })
    assert.equal(backport.res.status, 0, backport.res.stdout + backport.res.stderr)
    assert.ok(backport.calls.find(c => c[1] === 'create').includes('--latest=false'))
    assert.ok(backport.calls.find(c => c[1] === 'edit').includes('--latest=false'))
    assert.equal(backport.finalState.tagRelease.isLatest, false)
    assert.equal(backport.finalState.latestReleaseTag, 'v1.1.0')

    // 4. Newer stable release using numeric SemVer comparison (v1.10.0 > v1.2.0) -> --latest=true
    const newerSemver = runPublishScenario('newer-semver', { tag: 'v1.10.0', latestReleaseTag: 'v1.2.0' })
    assert.equal(newerSemver.res.status, 0, newerSemver.res.stdout + newerSemver.res.stderr)
    assert.ok(newerSemver.calls.find(c => c[1] === 'edit').includes('--latest=true'))
    assert.equal(newerSemver.finalState.tagRelease.isLatest, true)
    assert.equal(newerSemver.finalState.latestReleaseTag, 'v1.10.0')

    // 5. Draft re-run: deletes incomplete draft (without --cleanup-tag), recreates draft, uploads all 8, publishes atomically
    const draftRerun = runPublishScenario('draft-rerun', {
      tag: 'v1.0.0-rc.3',
      initialTagRelease: { tagName: 'v1.0.0-rc.3', isDraft: true, assets: [{ name: 'install.sh' }] }
    })
    assert.equal(draftRerun.res.status, 0, draftRerun.res.stdout + draftRerun.res.stderr)
    assert.deepEqual(draftRerun.calls.map(c => c[1]), ['view', 'delete', 'create', 'upload', 'edit'])
    assert.ok(draftRerun.calls[1].includes('--yes') && !draftRerun.calls[1].includes('--cleanup-tag'))
    assert.equal(draftRerun.finalState.tagRelease.isDraft, false)
    assert.deepEqual(draftRerun.finalState.tagRelease.assets.map(a => a.name).sort(), [...draftRerun.expectedFiles].sort())

    // 6. Published re-run (complete asset set): exits 0 with notice and ZERO mutating gh calls
    const fullAssets = [
      'hermes-p2p-v1.0.0-rc.3-linux-amd64.tar.gz',
      'hermes-p2p-v1.0.0-rc.3-linux-arm64.tar.gz',
      'install.sh',
      'compose.p2p.yml',
      'README.md',
      'THIRD_PARTY_NOTICES',
      'SHA256SUMS',
      'SHA256SUMS.sigstore.json'
    ].map(name => ({ name }))
    const pubRerunOk = runPublishScenario('pub-rerun-ok', {
      tag: 'v1.0.0-rc.3',
      initialTagRelease: { tagName: 'v1.0.0-rc.3', isDraft: false, assets: fullAssets }
    })
    assert.equal(pubRerunOk.res.status, 0, pubRerunOk.res.stdout + pubRerunOk.res.stderr)
    assert.deepEqual(pubRerunOk.calls.map(c => c[1]), ['view'])
    assert.match(pubRerunOk.res.stdout, /::notice::.*already published/)
    assert.match(pubRerunOk.summary, /Already published/)

    // 7. Published re-run (incomplete / mismatched assets): fails loudly and NEVER clobbers
    const pubRerunBad = runPublishScenario('pub-rerun-bad', {
      tag: 'v1.0.0-rc.3',
      initialTagRelease: { tagName: 'v1.0.0-rc.3', isDraft: false, assets: [{ name: 'install.sh' }] }
    })
    assert.notEqual(pubRerunBad.res.status, 0, 'published release with missing assets must fail loudly')
    assert.deepEqual(pubRerunBad.calls.map(c => c[1]), ['view'])
    assert.match(pubRerunBad.res.stderr, /mismatched assets/)

    // 8. Unexpected gh API error: fails closed (does not treat outage as "release not found")
    const apiErr = runPublishScenario('api-err', {
      tag: 'v1.0.0-rc.3',
      viewError: 'HTTP 500: Internal Server Error'
    })
    assert.notEqual(apiErr.res.status, 0, 'gh API error must fail closed')
    assert.deepEqual(apiErr.calls.map(c => c[1]), ['view'])
    assert.match(apiErr.res.stderr, /gh release view v1\.0\.0-rc\.3 failed/)

    // 9. Codex concurrent-release interleaving: v1.0.5 starts when latest is v1.0.4,
    //    v1.1.0 finishes publishing during upload -> v1.0.5 re-reads latest right before edit
    //    and publishes with --latest=false, preserving v1.1.0 as latest.
    const concurrentOlder = runPublishScenario('concurrent-older-does-not-downgrade', {
      tag: 'v1.0.5',
      latestReleaseTag: 'v1.0.4',
      onUploadLatestTag: 'v1.1.0'
    })
    assert.equal(concurrentOlder.res.status, 0, concurrentOlder.res.stdout + concurrentOlder.res.stderr)
    assert.deepEqual(concurrentOlder.calls.map(c => c[1]), ['view', 'create', 'upload', 'view', 'edit'])
    assert.ok(concurrentOlder.calls[4].includes('--draft=false') && concurrentOlder.calls[4].includes('--latest=false'))
    assert.equal(concurrentOlder.finalState.tagRelease.isDraft, false)
    assert.equal(concurrentOlder.finalState.tagRelease.isLatest, false)
    assert.equal(concurrentOlder.finalState.latestReleaseTag, 'v1.1.0', 'older tag must NOT downgrade latest from v1.1.0 to v1.0.5')

    // 10. Reverse interleaving: v1.1.0 uploads while v1.0.5 becomes latest -> v1.1.0 still promotes to latest
    const concurrentNewer = runPublishScenario('concurrent-newer-promotes', {
      tag: 'v1.1.0',
      latestReleaseTag: 'v1.0.4',
      onUploadLatestTag: 'v1.0.5'
    })
    assert.equal(concurrentNewer.res.status, 0, concurrentNewer.res.stdout + concurrentNewer.res.stderr)
    assert.deepEqual(concurrentNewer.calls.map(c => c[1]), ['view', 'create', 'upload', 'view', 'edit'])
    assert.ok(concurrentNewer.calls[4].includes('--draft=false') && concurrentNewer.calls[4].includes('--latest=true'))
    assert.equal(concurrentNewer.finalState.tagRelease.isLatest, true)
    assert.equal(concurrentNewer.finalState.latestReleaseTag, 'v1.1.0')
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})
