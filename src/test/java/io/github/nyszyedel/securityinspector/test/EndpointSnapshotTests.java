package io.github.nyszyedel.securityinspector.test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import io.github.nyszyedel.securityinspector.EndpointDescription;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.assertj.core.api.Assertions.assertThat;

class EndpointSnapshotTests {

	@TempDir
	private Path directory;

	@Test
	void namesOfLambdasAndHashCodesDoNotMatter() {
		snapshot("com.example.Rules$$Lambda/0x00000ff801234567@1b2c3d4e").write();
		assertThat(snapshot("com.example.Rules$$Lambda/0x00000ff809999999@5f6a7b8c").differences()).isEmpty();

		snapshot("com.example.TenantRule@1b2c3d4e").write();
		assertThat(snapshot("com.example.TenantRule@5f6a7b8c").differences()).isEmpty();
	}

	@Test
	void beansInExpressionsMatter() {
		snapshot("@facade.allowed()").write();
		assertThat(snapshot("@decade.allowed()").differences()).containsExactly("- GET /a -> @facade.allowed()",
				"+ GET /a -> @decade.allowed()");
	}

	@Test
	void reportsUnresolvedMergeConflicts() throws IOException {
		snapshot("authenticated").write();
		Path file = this.directory.resolve("snapshot.txt");
		Files.writeString(file, "<<<<<<< HEAD\n" + Files.readString(file) + "=======\n>>>>>>> main\n");
		assertThat(snapshot("authenticated").differences()).containsExactlyInAnyOrder("- <<<<<<< HEAD", "- =======",
				"- >>>>>>> main");
	}

	private EndpointSnapshot snapshot(String access) {
		return new EndpointSnapshot(this.directory.resolve("snapshot.txt"),
				List.of(new EndpointDescription("GET", "/a", "A#a()", "chain", access, List.of(), false)));
	}

}
