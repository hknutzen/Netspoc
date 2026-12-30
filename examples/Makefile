# Makefile for examples

find := $(shell find . -maxdepth 1 -type d)
dirs := $(filter-out %.code . , $(find:./%=%))
codedirs := $(dirs:%=%.code)

all:	$(codedirs)

$(codedirs): %.code: % ../bin/netspoc
	../bin/netspoc -q $< $@
	rm $@/*.config $@/*.rules
