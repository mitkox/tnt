#include <string.h>

int safe_copy(char *dst, size_t dstsz, const char *src)
{
	return strlcpy(dst, src, dstsz) >= dstsz;
}
