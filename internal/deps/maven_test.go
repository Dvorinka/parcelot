package deps

import "testing"

func TestResolvePOMFilesInheritsDependencyManagement(t *testing.T) {
	parent := []byte(`<project>
  <groupId>com.example</groupId>
  <artifactId>parent</artifactId>
  <version>2.0.0</version>
  <packaging>pom</packaging>
  <properties><guice.version>4.2.3</guice.version></properties>
  <dependencyManagement><dependencies>
    <dependency>
      <groupId>com.google.inject</groupId>
      <artifactId>guice</artifactId>
      <version>${guice.version}</version>
    </dependency>
  </dependencies></dependencyManagement>
  <modules><module>core</module></modules>
</project>`)
	child := []byte(`<project>
  <parent>
    <groupId>com.example</groupId>
    <artifactId>parent</artifactId>
    <version>2.0.0</version>
  </parent>
  <artifactId>core</artifactId>
  <dependencies>
    <dependency>
      <groupId>com.google.inject</groupId>
      <artifactId>guice</artifactId>
    </dependency>
    <dependency>
      <groupId>org.slf4j</groupId>
      <artifactId>slf4j-api</artifactId>
      <version>1.7.25</version>
    </dependency>
  </dependencies>
</project>`)
	results, errs := ResolvePOMFiles(map[string][]byte{
		"pom.xml":      parent,
		"core/pom.xml": child,
	})
	if len(errs) != 0 {
		t.Fatalf("resolve errors: %v", errs)
	}
	core := results["core/pom.xml"]
	if len(core.Dependencies) != 2 {
		t.Fatalf("core deps = %+v, want 2", core.Dependencies)
	}
	guice := findDependency(t, core, "guice")
	if guice.Version != "4.2.3" || guice.PURL != "pkg:maven/com.google.inject/guice@4.2.3" {
		t.Fatalf("guice = %+v, want managed version resolved from parent property", guice)
	}
}
