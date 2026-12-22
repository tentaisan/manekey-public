/* Candidate PSA adapter: allocate from the SDK's existing malloc/free pair. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

void *manekey_mg24_candidate_calloc(size_t count, size_t size) {
  if (size != 0 && count > SIZE_MAX / size) return NULL;
  size_t bytes = count * size;
  void *memory = malloc(bytes);
  if (memory != NULL) memset(memory, 0, bytes);
  return memory;
}

#ifdef MANEKEY_MG24_EXPORT_CALLOC
void *calloc(size_t count, size_t size) {
  return manekey_mg24_candidate_calloc(count, size);
}
#endif
