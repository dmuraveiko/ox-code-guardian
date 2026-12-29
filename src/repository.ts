// Only public GitHub HTTPS paths. No credentials, ports, escapes or ref suffixes.
export function isRepositoryUrl(input: string): boolean {
	return (
		/^https:\/\/github\.com\/[a-z0-9][a-z0-9-]{0,38}\/[a-z0-9_.-]{1,100}\/?$/i.test(
			input,
		) && !/\/\.{1,2}\/?$/.test(input)
	);
}
