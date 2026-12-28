import path from 'node:path'

import { PackageURL } from 'packageurl-js'

import { getCustomPath, getWrapperPreference, invokeCommand, traverseForWrapper } from "../tools.js"

/** @typedef {import('../provider').Provider} Provider */

/** @typedef {import('../provider').Provided} Provided */

/** @typedef {{name: string, version: string}} Package */

/** @typedef {{groupId: string, artifactId: string, version: string, scope: string, ignore: boolean}} Dependency */

/**
 * @type {string} ecosystem for java maven packages.
 * @private
 */
export const ecosystem_maven = 'maven'
export const ecosystem_gradle = 'gradle'

/**
 * Maven 3 artifact types whose files are JARs, and their implicit classifiers.
 * Verbose trees print a resolved row with its type and an omitted row with its
 * extension, e.g. a resolved `x:test-jar:tests:1.0` row and an omitted
 * `(x:jar:tests:1.0 ...)` row. A POM declaration can leave the classifier out.
 */
const MAVEN_JAR_TYPES = new Map([
	['ejb', ''],
	['ejb-client', 'client'],
	['javadoc', 'javadoc'],
	['java-source', 'sources'],
	['maven-plugin', ''],
	['test-jar', 'tests']
])

export default class Base_Java {
	DEP_REGEX = /(([-a-zA-Z0-9._]{2,})|[0-9])/g
	CONFLICT_REGEX = /.*omitted for conflict with (\S+)\)/

	/**
	 * Maven dependency scopes. Used to detect whether the trailing column of a
	 * dependency-tree line is a scope keyword — which in turn signals that an
	 * optional classifier column is present between the packaging and version.
	 * @type {string[]}
	 */
	static MAVEN_SCOPES = ['compile', 'provided', 'runtime', 'test', 'system', 'import']

	globalBinary
	localWrapper

	/**
	 *
	 * @param {string} globalBinary name of the global binary
	 * @param {string} localWrapper name of the local wrapper filename
	 */
	constructor(globalBinary, localWrapper) {
		this.globalBinary = globalBinary
		this.localWrapper = localWrapper
	}

	/**
	 * Returns the package manager name (e.g. mvn, gradle)
	 * @returns {string}
	 */
	packageManagerName() {
		return this.globalBinary
	}

	/**
	 * Populates the SBOM instance with the parsed graph, keeping only dependencies
	 * whose resolved scope is selected.
	 *
	 * Verbose trees repeat a dependency as parenthesized omitted rows, labeled
	 * with the scope of that path rather than the scope Maven resolved, so every
	 * row is judged by the scope of the dependency's resolved row. Keep original
	 * edges only where both endpoints are selected and the parent is reachable
	 * from the project root through selected dependencies.
	 * @param {string} root - The root line of the dependency tree
	 * @param {Array} lines - The tree lines below the root
	 * @param {Sbom} sbom - The SBOM where the dependencies are being added
	 * @param {Set<string>} includeScopes - The selected Maven dependency scopes
	 */
	parseDependencyTree(root, lines, sbom, includeScopes) {
		const parseRow = line => {
			const coord = this.parseCoordinate(line)
			const purl = this.parseDep(line)
			// Type and classifier are part of the key because one PURL can name two
			// artifacts with different scopes, e.g. `x:jar:1.0:compile` and `x:pom:1.0:test`.
			const scopeKey = `${this._mavenArtifactKey(coord)}:${coord.version}`
			return {
				depth: this._getDepth(line),
				purl,
				scopeKey,
				// A conflict row matches its winner's scopeKey but can have a different
				// PURL: `(x:jar:linux:1.0 - omitted for conflict with 2.0)` becomes x@2.0,
				// while the winner is x@2.0-linux. Known gap: the winner's children are
				// not followed from such a row, although Maven ships them.
				key: `${scopeKey}|${purl.toString()}`,
				scope: coord.scope,
				omitted: this._isOmittedLine(line)
			}
		}
		const end = lines.findIndex(line => this._getDepth(line) <= 0)
		const rows = (end === -1 ? lines : lines.slice(0, end)).map(parseRow)
		// Path scope and resolved scope can differ in both directions: a compile
		// dependency can be printed in full under a test parent, with only an omitted
		// duplicate under a compile parent, and a runtime parent can list omitted
		// rows labeled runtime for artifacts Maven resolved as compile.
		const resolvedScopes = new Map(rows.filter(row => !row.omitted).map(row => [row.scopeKey, row.scope]))

		const rootRow = { ...parseRow(root), depth: 0, selected: true }
		const ancestors = [rootRow]
		const childrenByParent = new Map()
		for (const row of rows) {
			while (ancestors[ancestors.length - 1].depth >= row.depth) {
				ancestors.pop()
			}
			const scope = resolvedScopes.get(row.scopeKey) ?? row.scope
			row.selected = scope != null && includeScopes.has(scope)
			row.parent = ancestors[ancestors.length - 1]
			ancestors.push(row)
			if (row.selected && row.parent.selected) {
				const children = childrenByParent.get(row.parent.key) ?? []
				children.push(row.key)
				childrenByParent.set(row.parent.key, children)
			}
		}

		// A selected row can sit under an unselected one. With only runtime selected,
		// in `a (compile) -> b (runtime) -> c (runtime)` the a -> b edge is dropped, so
		// b -> c must be dropped too. Edges are followed by key, so children printed
		// under a dependency's resolved row are also reached from its omitted duplicates.
		const reachable = new Set([rootRow.key])
		const pending = [rootRow.key]
		while (pending.length > 0) {
			for (const child of childrenByParent.get(pending.pop()) ?? []) {
				if (!reachable.has(child)) {
					reachable.add(child)
					pending.push(child)
				}
			}
		}
		for (const row of rows) {
			if (row.selected && row.parent.selected && reachable.has(row.parent.key)) {
				sbom.addDependency(row.parent.purl, row.purl)
			}
		}
	}

	/**
	 * Whether a dependency-tree line is a parenthesized omitted row (a duplicate
	 * or conflict loser) rather than the dependency's resolved row.
	 * @param {string} line - line from a dependency tree
	 * @returns {boolean}
	 * @protected
	 */
	_isOmittedLine(line) {
		return line.trim().replace(/^[|+\\\- ]+/, '').startsWith('(')
	}

	/**
	 * Calculates how deep in the graph is the given line
	 * @param {string} line - line to calculate the depth from
	 * @returns {number} The calculated depth
	 * @protected
	 */
	_getDepth(line) {
		if (!line || line.trim() === '') { return -1; }
		if (line.match(/^\w/)) { return 0; }
		return ((line.indexOf('-') - 1) / 3) + 1;
	}

	/**
	 * Parse a single dependency-tree line into its Maven coordinate parts.
	 *
	 * This is the single source of truth for interpreting a dependency-tree
	 * line. Both {@link parseDep} (used to build SBOM component PURLs) and the
	 * Maven hash-map builder rely on it, so the PURL key and the artifact file
	 * path can never drift from one another.
	 *
	 * A line has the shape `groupId:artifactId:packaging[:classifier]:version[:scope]`.
	 * The classifier column is only present when a sixth column holds a known
	 * Maven scope keyword; otherwise the fourth column is the version.
	 *
	 * @param {string} line - line to parse from a dependency tree
	 * @returns {{groupId: string, artifactId: string, packaging: string, classifier: (string|null), version: string, scope: (string|null), overridden: boolean}}
	 *   Parsed coordinate. `version` is the resolved concrete version — when the
	 *   line carries a conflict override the override version replaces it and
	 *   `overridden` is set, mirroring how Maven records the winning version.
	 */
	parseCoordinate(line) {
		const parts = line.split(':').map(part => part ? part.match(this.DEP_REGEX)?.[0] ?? '' : '')
		const groupId = parts[0] ?? ''
		const artifactId = parts[1] ?? ''
		const packaging = parts[2] ?? ''
		// A classifier column exists only when a sixth column holds a scope keyword.
		const hasClassifier = parts.length >= 6 && Base_Java.MAVEN_SCOPES.includes(parts[5])
		const classifier = hasClassifier ? parts[3] : null
		let version = (hasClassifier ? parts[4] : parts[3]) ?? ''
		const scope = hasClassifier ? parts[5] : (parts.length >= 5 ? parts[4] : null)
		// A conflict override replaces the resolved version entirely.
		const override = line.match(this.CONFLICT_REGEX)
		const overridden = Boolean(override)
		if (overridden) {
			version = override[1]
		}
		return { groupId, artifactId, packaging, classifier, version, scope, overridden }
	}

	/**
	 * Match Maven artifacts by extension and classifier before converting them to SBOM PURLs.
	 * The caller adds the resolved version or scope as needed for its lookup.
	 * @param {{groupId: string, artifactId: string, packaging?: string, classifier?: string|null}} coord
	 * @returns {string}
	 * @protected
	 */
	_mavenArtifactKey({ groupId, artifactId, packaging = 'jar', classifier }) {
		// Only an absent POM classifier gets the type default. A tree's null is already resolved.
		const resolvedClassifier = classifier === undefined ? MAVEN_JAR_TYPES.get(packaging) : classifier
		return `${groupId}:${artifactId}:${this._mavenExtension(packaging)}:${resolvedClassifier ?? ''}`
	}

	/**
	 * The file extension of a Maven artifact type, e.g. `jar` for `test-jar`.
	 * @param {string} packaging - the Maven type
	 * @returns {string}
	 * @protected
	 */
	_mavenExtension(packaging) {
		return MAVEN_JAR_TYPES.has(packaging) ? 'jar' : packaging
	}

	/**
	 * Build the canonical PackageURL for a parsed coordinate.
	 *
	 * The classifier is folded into the version component (e.g.
	 * `4.1.0-linux-x86_64`) except when the version came from a conflict
	 * override, in which case the override version stands alone — matching the
	 * historical behavior of {@link parseDep}.
	 *
	 * @param {{groupId: string, artifactId: string, classifier: (string|null), version: string, overridden: boolean}} coord
	 * @returns {PackageURL} The canonical packageURL for the coordinate
	 * @protected
	 */
	_coordinateToPurl(coord) {
		const purlVersion = (coord.classifier && !coord.overridden)
			? `${coord.version}-${coord.classifier}`
			: coord.version
		return this.toPurl(coord.groupId, coord.artifactId, purlVersion)
	}

	/**
	 * Create a PackageURL from any line in a Text Graph dependency tree for a manifest path.
	 * @param {string} line - line to parse from a dependencies.txt file
	 * @returns {PackageURL} The parsed packageURL
	 */
	parseDep(line) {
		const coord = this.parseCoordinate(line)
		if (coord.groupId.trim() === '') {
			throw new Error(`Artifact coordinates should have a non-empty group ID: ${line}`);
		}
		return this._coordinateToPurl(coord);
	}

	/**
	 * Returns a PackageUrl For Java maven dependencies
	 * @param group
	 * @param artifact
	 * @param version
	 * @return {PackageURL}
	 */
	toPurl(group, artifact, version) {
		if (typeof version === "number") {
			version = version.toString()
		}
		return new PackageURL('maven', group, artifact, version, undefined, undefined);
	}

	/** This method invokes command string in a process in a synchronous way.
	 * Exists for stubbing in tests.
	 * @param bin - the command to be invoked
	 * @param args - the args to pass to the binary
	 * @param {import('child_process').ExecFileOptionsWithStringEncoding} [opts={}]
	 * @protected
	 */
	_invokeCommand(bin, args, opts={}) { return invokeCommand(bin, args, opts) }

	/**
	 *
	 * @param {string} manifestPath
	 * @param {{}} opts
	 * @returns string
	 */
	selectToolBinary(manifestPath, opts) {
		const manifestDir = path.dirname(manifestPath)
		const toolPath = getCustomPath(this.globalBinary, opts)

		const useWrapper = getWrapperPreference(this.globalBinary, opts)
		if (useWrapper) {
			const wrapper = traverseForWrapper(manifestDir, this.localWrapper)
			if (wrapper !== undefined) {
				try {
					this._invokeCommand(wrapper, ['--version'], {cwd: manifestDir})
				} catch (error) {
					throw new Error(`failed to check for ${this.localWrapper}`, {cause: error})
				}
				return wrapper
			}
		}
		// verify tool is accessible, if wrapper was not requested or not found
		try {
			this._invokeCommand(toolPath, ['--version'], {cwd: manifestDir})
		} catch (error) {
			if (error.code === 'ENOENT') {
				throw new Error((useWrapper ? `${this.localWrapper} not found and ` : '') + `${this.globalBinary === 'mvn' ? 'maven' : 'gradle'} not found at ${toolPath}`)
			} else {
				throw new Error(`failed to check for ${this.globalBinary === 'mvn' ? 'maven' : 'gradle'}`, {cause: error})
			}
		}
		return toolPath
	}

}
