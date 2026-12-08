
CC = clang

CFLAGS = -std=c17 -Wall -Wextra -Wpedantic

NATIVE = native
BUILD = build

TARGETS = $(BUILD)/oculus \
          $(BUILD)/traffic \
          $(BUILD)/connections

.PHONY: all test

all: $(TARGETS)

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/oculus: $(NATIVE)/interface.c $(NATIVE)/network.h | $(BUILD)
	$(CC) $(CFLAGS) $< -o $@

$(BUILD)/traffic: $(NATIVE)/traffic.c $(NATIVE)/network.h | $(BUILD)
	$(CC) $(CFLAGS) $< -o $@

$(BUILD)/connections: $(NATIVE)/connections.c | $(BUILD)
	$(CC) $(CFLAGS) $< -o $@ -lproc

test:
	python3 -m unittest discover -s tests -v


JAVA_BUILD = $(BUILD)/java

JAVAC = javac

.PHONY: java

java: $(JAVA_BUILD)/SecurityAnalyzer.class

$(JAVA_BUILD):
	mkdir -p $(JAVA_BUILD)

$(JAVA_BUILD)/SecurityAnalyzer.class: analytics/SecurityAnalyzer.java | $(JAVA_BUILD)
	$(JAVAC) -Xlint:all -d $(JAVA_BUILD) $<

