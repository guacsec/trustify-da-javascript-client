import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { EOL } from 'os'

import { XMLParser } from 'fast-xml-parser'

import { getLicense } from '../license/license_utils.js'
import Sbom from '../sbom.js'
import { getCustom, getMavenIncludeScopes, invokeCommand, stripScopeArgs } from '../tools.js'
import { filterManifestPathsByDiscoveryIgnore, resolveWorkspaceDiscoveryIgnore } from '../workspace.js'

import Base_java, { ecosystem_maven } from "./base_java.js";


/** @typedef {import('../provider').Provider} Provider */

/** @typedef {import('../provider').Provided} Provided */

/** @typedef {{name: string, version: string}} Package */

/** @typedef {{groupId: string, artifactId: string, version: string, packaging?: string, classifier?: string, scope: string, ignore: boolean}} Dependency */

// Matches the legacy `exhortignore` and new `trustify-da-ignore` markers as whole
// tokens. The trailing `(?![\w-])` boundary prevents lookalikes such as
// `trustify-da-ignore-disabled` from being treated as ignore directives.
const IGNORE_MARKER_REGEX = /(exhortignore|trustify-da-ignore)(?![\w-])/

export default class Java_maven extends Base_java {
	constructor() {
		super('mvn', 'mvnw' + (process.platform === 'win32' ? '.cmd' : ''))
	}

	/**
	 * @param {string} manifestName - the subject manifest name-type
	 * @returns {boolean} - return true if `pom.xml` is the manifest name-type
	 */
	isSupported(manifestName) {
		return 'pom.xml' === manifestName
	}

	/**
	 * @param {string} manifestDir - the directory where the manifest lies
	 */
	validateLockFile() { return true; }

	/**
	 * Provide content and content type for maven-maven stack analysis.
	 * @param {string} manifest - the manifest path or name
	 * @param {{}} [opts={}] - optional various options to pass along the application
	 * @returns {Promise<Provided>}
	 */
	async provideStack(manifest, opts = {}) {
		return {
			ecosystem: ecosystem_maven,
			content: await this.#createSbomStackAnalysis(manifest, opts),
			contentType: 'application/vnd.cyclonedx+json'
		}
	}

	/**
	 * Provide content and content type for maven-maven component analysis.
	 * @param {string} manifest - path to the manifest file
	 * @param {{}} [opts={}] - optional various options to pass along the application
	 * @returns {Provided}
	 */
	provideComponent(manifest, opts = {}) {
		return {
			ecosystem: ecosystem_maven,
			content: this.#getSbomForComponentAnalysis(manifest, opts),
			contentType: 'application/vnd.cyclonedx+json'
		}
	}

	/**
	 * Read license from pom.xml manifest, with fallback to LICENSE file
	 * @param {string} manifestPath - path to pom.xml
	 * @returns {string|null}
	 */
	readLicenseFromManifest(manifestPath) {
		let fromPom = null;
		try {
			const xml = fs.readFileSync(manifestPath, 'utf-8');
			const parser = new XMLParser({ ignoreAttributes: false });
			const obj = parser.parse(xml);
			const project = obj?.project;
			if (project?.licenses?.license) {
				const license = Array.isArray(project.licenses.license)
					? project.licenses.license[0]
					: project.licenses.license;
				fromPom = (license?.name && license.name.trim()) || null;
			}
		} catch {
			// leave fromPom as null
		}
		return getLicense(fromPom, manifestPath);
	}

	/** Reads additional Maven args without allowing them to pre-filter the dependency tree. */
	#getMavenArgs(opts) {
		const mvnArgs = JSON.parse(getCustom('TRUSTIFY_DA_MVN_ARGS', '[]', opts))
		if (!Array.isArray(mvnArgs)) {
			throw new Error(`configured maven args is not an array, is a ${typeof mvnArgs}`)
		}
		return stripScopeArgs(mvnArgs)
	}

	/**
	 * Create a Dot Graph dependency tree for a manifest path.
	 * @param {string} manifest - path for pom.xml
	 * @param {{}} [opts={}] - optional various options to pass along the application
	 * @returns {Promise<string>} the Dot Graph content
	 * @private
	 */
	async #createSbomStackAnalysis(manifest, opts = {}) {
		const includeScopes = getMavenIncludeScopes(opts)
		const manifestDir = path.dirname(manifest)
		const mvn = this.selectToolBinary(manifest, opts)
		const mvnArgs = this.#getMavenArgs(opts)

		// clean maven target
		try {
			this._invokeCommand(mvn, ['-q', 'clean', ...mvnArgs], { cwd: manifestDir })
		} catch (error) {
			throw new Error(`failed to clean maven target`, { cause: error })
		}

		// create dependency graph in a temp file
		let tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'trustify_da_'))
		let tmpDepTree = path.join(tmpDir, 'mvn_deptree.txt')
		// build initial command (dot outputType is not available for verbose mode)
		let depTreeCmdArgs = ['-q', 'org.apache.maven.plugins:maven-dependency-plugin:3.6.0:tree',
			'-Dverbose',
			'-DoutputType=text', `-DoutputFile=${tmpDepTree}`]
		// exclude ignored dependencies, exclude format is groupId:artifactId:scope:version.
		// version and scope are marked as '*' if not specified (we do not use scope yet)
		let ignoredDeps = new Array()
		let ignoredArgs = new Array()
		// Stack ignore markers apply across all scopes, independent of the scan selection.
		this.#getDependencies(manifest).forEach(dep => {
			if (dep.ignore) {
				ignoredArgs.push(`${dep['groupId']}:${dep['artifactId']}`)
				//version is not reliable because we're not resolving the effective pom
				ignoredDeps.push(this.toPurl(dep.groupId, dep.artifactId))
			}
		})
		if (ignoredArgs.length > 0) {
			depTreeCmdArgs.push(`-Dexcludes=${ignoredArgs.join(',')}`)
		}
		// execute dependency tree command
		try {
			this._invokeCommand(mvn, [...depTreeCmdArgs, ...mvnArgs], { cwd: manifestDir })
		} catch (error) {
			throw new Error(`failed creating maven dependency tree`, { cause: error })
		}
		// read dependency tree from temp file
		let content = fs.readFileSync(tmpDepTree)
		if (process.env["TRUSTIFY_DA_DEBUG"] === "true") {
			console.error("Dependency tree that will be used as input for creating the BOM =>" + EOL + EOL + content.toString())
		}
		const depTreeContent = content.toString()
		const sbomModel = this._buildSbomFromTextFormat(depTreeContent, manifest, includeScopes)
		// Hash only the components kept by the scope selection, not the full Maven tree.
		const hashMap = await this._buildMavenHashMap(depTreeContent, opts, new Set(sbomModel.getComponentPurls()))
		sbomModel.attachHashes(hashMap)
		const sbom = sbomModel.filterIgnoredDeps(ignoredDeps).getAsJsonString(opts)
		// delete temp file and directory
		fs.rmSync(tmpDir, { recursive: true, force: true })
		// return dependency graph as string
		return sbom
	}

	/** @type {Object<string, string>} Packaging types that produce .jar files despite non-jar packaging names. */
	static PACKAGING_TO_JAR = { 'bundle': 'jar', 'eclipse-plugin': 'jar' }

	/**
	 * Build a Map of PURL string → CycloneDX hash entries by reading artifact files from the local Maven repository.
	 *
	 * Both the artifact file path and the hash-map key are derived from the
	 * shared {@link Base_java#parseCoordinate} parser: the file path uses the
	 * resolved version and raw classifier, while the key uses the same canonical
	 * PURL builder as {@link Base_java#parseDep}. This guarantees the key always
	 * matches the PURL that {@link Base_java#parseDependencyTree} looks up.
	 *
	 * @param {string} depTreeText Raw dependency tree text from mvn dependency:tree
	 * @param {{}} [opts={}] Options bag (may contain TRUSTIFY_DA_MVN_REPO)
	 * @param {Set<string>} [selectedPurls] When given, only artifacts with these PURLs are hashed
	 * @returns {Promise<Map<string, Array<{alg: string, content: string}>>>}
	 */
	async _buildMavenHashMap(depTreeText, opts = {}, selectedPurls) {
		const m2Repo = getCustom('TRUSTIFY_DA_MVN_REPO', path.join(os.homedir(), '.m2', 'repository'), opts)
		const hashMap = new Map()
		const lines = depTreeText.split(EOL)
		// Track hash coverage so an incomplete .m2 cache (e.g. ephemeral CI
		// containers or resolve-only phases) surfaces a summary warning instead
		// of silently producing an SBOM with missing hashes.
		let attempted = 0
		let missed = 0

		for (const rawLine of lines) {
			const trimmed = rawLine.trim()
			// Strip leading tree-drawing characters (e.g. "\-", "+-", "|") so the
			// parenthesized-line check sees the coordinate itself. Omitted
			// duplicate/conflict lines start with these characters after trim(),
			// then an opening "(" — without stripping, the "(" check never fires.
			const cleaned = trimmed.replace(/^[|+\\\- ]+/, '')
			if (!cleaned || cleaned.startsWith('(')) { continue }

			const coord = this.parseCoordinate(rawLine)
			if (!coord.groupId || !coord.artifactId || !coord.packaging) { continue }
			if (coord.packaging === 'pom') { continue }

			// Key by the exact PURL parseDep() produces, so the lookup in
			// parseDependencyTree (hashMap.get(to.toString())) always hits.
			const purl = this._coordinateToPurl(coord).toString()
			if (selectedPurls && !selectedPurls.has(purl)) { continue }
			// The same artifact recurs across dependency-tree branches — notably in
			// multi-module reactor builds, where every module re-lists shared deps.
			// The digest is deterministic per PURL, so skip the redundant file read
			// and SHA-256 computation once this PURL is already hashed.
			if (hashMap.has(purl)) { continue }

			const ext = Java_maven.PACKAGING_TO_JAR[coord.packaging] || coord.packaging
			const groupPath = coord.groupId.replaceAll('.', path.sep)
			const fileName = coord.classifier
				? `${coord.artifactId}-${coord.version}-${coord.classifier}.${ext}`
				: `${coord.artifactId}-${coord.version}.${ext}`
			const artifactPath = path.join(m2Repo, groupPath, coord.artifactId, coord.version, fileName)

			attempted++
			try {
				const stream = fs.createReadStream(artifactPath)
				const hash = crypto.createHash('sha256')
				for await (const chunk of stream) {
					hash.update(chunk)
				}
				const digest = hash.digest('hex')
				hashMap.set(purl, [{ alg: 'SHA-256', content: digest }])
			} catch {
				missed++
				if (process.env['TRUSTIFY_DA_DEBUG'] === 'true') {
					console.error(`Maven hash: artifact not found at ${artifactPath}, omitting hash`)
				}
			}
		}
		// Mirror the pip provider's convention (python_controller.js): surface an
		// unconditional warning when hashes could not be computed, so incomplete
		// hash coverage is visible even without TRUSTIFY_DA_DEBUG.
		if (missed > 0) {
			console.warn(`Maven hash: ${missed} of ${attempted} artifacts could not be read from the local .m2 cache; SBOM will be generated without hashes for those components.`)
		}
		return hashMap
	}

	/**
	 * @param {String} textGraphList Text graph String of the manifest
	 * @param {[String]} ignoredDeps List of ignored dependencies to be omitted from sbom
	 * @param {{}} opts Options
	 * @param {String} manifestPath Path to the pom.xml manifest
	 * @param {Map<string, Array<{alg: string, content: string}>>} [hashMap] PURL→hashes map
	 * @param {Set<string>} [includeScopes] The resolved Maven dependency scopes
	 * @return {String} formatted sbom Json String with all dependencies
	 */
	createSbomFileFromTextFormat(
		textGraphList, ignoredDeps, opts, manifestPath, hashMap, includeScopes = getMavenIncludeScopes(opts)
	) {
		const sbom = this._buildSbomFromTextFormat(textGraphList, manifestPath, includeScopes);
		// Attach Maven artifact hashes as a post-processing step, keeping this
		// Maven-specific concern out of the shared dependency-tree parser.
		sbom.attachHashes(hashMap);
		return sbom.filterIgnoredDeps(ignoredDeps).getAsJsonString(opts);
	}

	/**
	 * @param {String} textGraphList Text graph String of the manifest
	 * @param {String} manifestPath Path to the pom.xml manifest
	 * @param {Set<string>} includeScopes The resolved Maven dependency scopes
	 * @return {Sbom} sbom with the selected dependencies, before hashes and ignores are applied
	 */
	_buildSbomFromTextFormat(textGraphList, manifestPath, includeScopes) {
		let lines = textGraphList.split(EOL);
		// get root component
		let root = lines[0];
		let rootPurl = this.parseDep(root);
		const license = this.readLicenseFromManifest(manifestPath);
		let sbom = new Sbom();
		sbom.addRoot(rootPurl, license);
		this.parseDependencyTree(root, lines.slice(1), sbom, includeScopes);
		return sbom;
	}

	/**
	 * Create a dependency list for a manifest content.
	 * @param {{}} [opts={}] - optional various options to pass along the application
	 * @returns {[Dependency]} the Dot Graph content
	 * @private
	 */
	#getSbomForComponentAnalysis(manifestPath, opts = {}) {
		const includeScopes = getMavenIncludeScopes(opts)
		const mvn = this.selectToolBinary(manifestPath, opts)
		const mvnArgs = this.#getMavenArgs(opts)

		const tmpEffectivePom = path.resolve(path.join(path.dirname(manifestPath), 'effective-pom.xml'))

		// create effective pom and save to temp file
		try {
			this._invokeCommand(mvn, ['-q', 'help:effective-pom', `-Doutput=${tmpEffectivePom}`, ...mvnArgs], { cwd: path.dirname(manifestPath) })
		} catch (error) {
			throw new Error(`failed creating maven effective pom`, { cause: error })
		}
		// collect ignored dependencies from the original pom, whatever their scope
		let ignored = this.#getDependencies(manifestPath).filter(d => d.ignore)
		// keep every effective-pom dependency in a selected scope that is not ignored
		/** @type [Dependency] */
		let dependencies = this.#getDependencies(tmpEffectivePom)
			.filter(d => includeScopes.has(d.scope) && !this.#dependencyIn(d, ignored))
		dependencies = this.#resolveVersionRanges(dependencies, manifestPath, opts)
		let sbom = new Sbom();
		let rootDependency = this.#getRootFromPom(tmpEffectivePom, manifestPath);
		let purlRoot = this.toPurl(rootDependency.groupId, rootDependency.artifactId, rootDependency.version)
		const license = this.readLicenseFromManifest(manifestPath);
		sbom.addRoot(purlRoot, license)
		dependencies.forEach(dep => {
			let currentPurl = this.toPurl(dep.groupId, dep.artifactId, dep.version)
			sbom.addDependency(purlRoot, currentPurl)
		})
		fs.rmSync(tmpEffectivePom)

		// return dependencies list
		return sbom.getAsJsonString(opts)
	}

	/**
	 *
	 * @param effectivePomManifest effective pom manifest path
	 * @param originalManifest pom.xml manifest path
	 * @return {Dependency} returns the root dependency for the pom
	 * @private
	 */
	#getRootFromPom(effectivePomManifest) {

		let parser = new XMLParser()
		let buf = fs.readFileSync(effectivePomManifest)
		let effectivePomStruct = parser.parse(buf.toString())
		let pomRoot
		if (effectivePomStruct['project']) {
			pomRoot = effectivePomStruct['project']
		} else { // if there is no project root tag, then it's a multi module/submodules aggregator parent POM
			for (let proj of effectivePomStruct['projects']['project']) {
				// need to choose the aggregate POM and not one of the modules.
				if (proj.packaging && proj.packaging === 'pom') {
					pomRoot = proj
				}
			}
		}
		/** @type Dependency */
		let rootDependency = {
			groupId: pomRoot['groupId'],
			artifactId: pomRoot['artifactId'],
			version: pomRoot['version'],
			scope: '*',
			ignore: false
		}
		return rootDependency
	}

	/**
	 * Get a list of dependencies with marking of dependencies commented with
	 * <!--exhortignore--> or <!--trustify-da-ignore-->.
	 * Every declaration is returned with its real scope; an absent scope defaults to `compile`.
	 * @param {string} manifest - path for pom.xml
	 * @returns {[Dependency]} an array of dependencies
	 * @private
	 */
	#getDependencies(manifest) {
		/** @type [Dependency] */
		let ignored = []
		// build xml parser with options
		let parser = new XMLParser({
			commentPropName: '#comment', // mark comments with #comment
			isArray: (_, jpath) => 'project.dependencies.dependency' === jpath,
			parseTagValue: false
		})
		// read manifest pom.xml file into buffer
		let buf = fs.readFileSync(manifest)
		// parse manifest pom.xml to json
		let pomJson = parser.parse(buf.toString())
		// iterate over all dependencies and chery pick dependencies with an ignore comment
		let pomXml;
		// project without modules
		if (pomJson['project']) {
			if (pomJson['project']['dependencies'] !== undefined) {
				pomXml = pomJson['project']['dependencies']['dependency']
			} else {
				pomXml = []
			}
		} else { // project with modules
			pomXml = pomJson['projects']['project'].filter(project => project.dependencies !== undefined).flatMap(project => project.dependencies.dependency)
		}

		pomXml.forEach(dep => {
			let ignore = false
			if (dep['#comment'] && [].concat(dep['#comment']).some(comment => IGNORE_MARKER_REGEX.test(comment))) { // #comment is an array or a string
				ignore = true
			}
			ignored.push({
				groupId: dep['groupId'],
				artifactId: dep['artifactId'],
				version: dep['version'] ? dep['version'].toString() : '*',
				packaging: dep['type'] || 'jar',
				classifier: dep['classifier'],
				scope: dep['scope'] || 'compile',
				ignore: ignore
			})
		})
		// return list of dependencies
		return ignored
	}

	/**
	 * Utility function for looking up a dependency in a list of dependencies ignoring the "ignored"
	 * field
	 * @param dep {Dependency} dependency to look for
	 * @param deps {[Dependency]} list of dependencies to look in
	 * @returns boolean true if found dep in deps
	 * @private
	 */
	#dependencyIn(dep, deps) {
		// Ignore markers match across scopes, as when every POM entry used '*'.
		return deps.some(d => dep.artifactId === d.artifactId && dep.groupId === d.groupId)
	}

	/**
	 * Returns true if the given version string is a Maven version range
	 * (starts with '[' or '(').
	 * @param {string} version
	 * @returns {boolean}
	 * @private
	 */
	#isVersionRange(version) {
		return typeof version === 'string' && (version.startsWith('[') || version.startsWith('('))
	}

	/**
	 * Resolves Maven version ranges in the given dependency list by running
	 * maven-dependency-plugin:tree and reading the concrete versions it selects.
	 * If no dependency uses a version range, returns the list unchanged.
	 * @param {Dependency[]} dependencies
	 * @param {string} manifestPath
	 * @param {object} opts
	 * @returns {Dependency[]}
	 * @private
	 */
	#resolveVersionRanges(dependencies, manifestPath, opts = {}) {
		// short-circuit if no dependency has a version range
		if (!dependencies.some(dep => this.#isVersionRange(dep.version))) {
			return dependencies
		}

		const mvn = this.selectToolBinary(manifestPath, opts)
		const mvnArgs = this.#getMavenArgs(opts)
		const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'trustify_da_range_'))
		const tmpDepTree = path.join(tmpDir, 'mvn_deptree_ranges.txt')

		try {
			this._invokeCommand(mvn, [
				'-q',
				'org.apache.maven.plugins:maven-dependency-plugin:3.6.0:tree',
				'-DoutputType=text',
				`-DoutputFile=${tmpDepTree}`,
				...mvnArgs
			], { cwd: path.dirname(manifestPath) })

			const content = fs.readFileSync(tmpDepTree)
			const lines = content.toString().split(EOL).filter(l => l.trim() !== '')

			// Match by type, classifier and scope, so one variant or scope of an artifact
			// cannot overwrite the version resolved for another.
			/** @type {Map<string, string>} */
			const resolvedVersions = new Map()
			for (const line of lines) {
				if (this._getDepth(line) === 1) {
					const coord = this.parseCoordinate(line)
					resolvedVersions.set(`${this._mavenArtifactKey(coord)}:${coord.scope}`, coord.version)
				}
			}

			// Replace version ranges with resolved concrete versions
			return dependencies.map(dep => {
				if (this.#isVersionRange(dep.version)) {
					const key = `${this._mavenArtifactKey(dep)}:${dep.scope}`
					const resolved = resolvedVersions.get(key)
					if (resolved) {
						return { ...dep, version: resolved }
					}
				}
				return dep
			})
		} catch (error) {
			if (process.env["TRUSTIFY_DA_DEBUG"] === "true") {
				console.error("Failed to resolve Maven version ranges: " + error.message)
			}
			return dependencies
		} finally {
			fs.rmSync(tmpDir, { recursive: true, force: true })
		}
	}
}

const DEFAULT_MAVEN_DISCOVERY_IGNORE = [
	'**/target/**',
]

/**
 * Discover all pom.xml manifest paths in a Maven multi-module project.
 *
 * @param {string} workspaceRoot - Absolute or relative path to workspace root (must contain pom.xml)
 * @param {object} [opts={}]
 * @returns {Promise<string[]>} Paths to pom.xml files (absolute)
 */
export async function discoverMavenModules(workspaceRoot, opts = {}) {
	const root = path.resolve(workspaceRoot)
	const rootPom = path.join(root, 'pom.xml')

	if (!fs.existsSync(rootPom)) {
		return []
	}

	let mvnBin
	try {
		mvnBin = new Java_maven().selectToolBinary(rootPom, opts)
	} catch {
		return [rootPom]
	}
	const visited = new Set()
	const manifestPaths = [rootPom]

	collectMavenModules(root, mvnBin, visited, manifestPaths)

	const ignorePatterns = [...resolveWorkspaceDiscoveryIgnore(opts), ...DEFAULT_MAVEN_DISCOVERY_IGNORE]
	return filterManifestPathsByDiscoveryIgnore(manifestPaths, root, ignorePatterns)
}

/**
 * @param {string} dir - Absolute path to directory containing pom.xml
 * @param {string} mvnBin - Maven binary path
 * @param {Set<string>} visited - Already-visited directories (cycle guard)
 * @param {string[]} manifestPaths - Accumulator for discovered pom.xml paths
 */
function collectMavenModules(dir, mvnBin, visited, manifestPaths) {
	const resolvedDir = path.resolve(dir)
	if (visited.has(resolvedDir)) {
		return
	}
	visited.add(resolvedDir)

	const modules = listMavenModules(resolvedDir, mvnBin)
	for (const mod of modules) {
		const moduleDir = path.resolve(resolvedDir, mod)
		const modulePom = path.join(moduleDir, 'pom.xml')
		if (fs.existsSync(modulePom)) {
			manifestPaths.push(modulePom)
			collectMavenModules(moduleDir, mvnBin, visited, manifestPaths)
		}
	}
}

/**
 * @param {string} dir - Directory containing pom.xml
 * @param {string} mvnBin - Maven binary path
 * @returns {string[]} Module directory names (relative to `dir`)
 */
function listMavenModules(dir, mvnBin) {
	let output
	try {
		output = invokeCommand(mvnBin, [
			'help:evaluate',
			'-Dexpression=project.modules',
			'-q',
			'-DforceStdout',
			'-f', path.join(dir, 'pom.xml'),
			'--batch-mode',
		], { cwd: dir })
	} catch {
		return []
	}

	const raw = output.toString().trim()
	if (!raw || raw.startsWith('<modules')) {
		return []
	}
	return parseMavenModuleList(raw)
}

/**
 * @param {string} raw - Raw stdout from mvn help:evaluate -DforceStdout
 * @returns {string[]}
 */
function parseMavenModuleList(raw) {
	const parser = new XMLParser()
	const parsed = parser.parse(raw)
	const entries = parsed?.strings?.string ?? parsed?.list?.string
	if (!entries) { return [] }
	const list = Array.isArray(entries) ? entries : [entries]
	return list.map(s => String(s).trim()).filter(Boolean)
}
