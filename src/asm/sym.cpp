// Symbol table.  Labels are case-sensitive; for case-insensitive labels
// compare with strcasecmp instead of std::string's operator<.
#include <cstring>
#include <map>
#include <string>

extern "C" {
#include "asm662.h"
}

static std::map<std::string, symbol *> symtab;

extern "C" symbol *get_symbol(const char *name)
{
	auto it = symtab.find(name);
	if (it != symtab.end())
		return it->second;

	symbol *s = new symbol;
	s->name = strdup(name);
	s->value = 0;
	s->init = 0;
	symtab.emplace(name, s);
	return s;
}
