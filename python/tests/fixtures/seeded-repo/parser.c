#include <string.h>

int parse_payload(const char *input)
{
	char buf[16];

	strcpy(buf, input);
	return (int)buf[0];
}
