#include "lab.h"
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#ifdef TEST
#define main main_exclude
#endif

/**
 * @brief Prints the command line summary.
 *
 * @param to The stream to write to.
 */
static void usage(FILE *to)
{
  fputs("Usage: myapp [-s] <capture>\n"
        "\n"
        "  -s         print only the flow summary\n"
        "  <capture>  a pcap file of Ethernet frames\n",
        to);
}

/**
 * @brief Reads a whole file into a newly allocated buffer.
 *
 * @param path The file to read.
 * @param len  Set to the number of bytes read on success.
 * @return The buffer, which the caller must free, or NULL if the file cannot
 *         be opened or read or memory runs out. Never NULL for an empty file.
 */
static uint8_t *read_file(const char *path, size_t *len)
{
  FILE *f = fopen(path, "rb");
  if (f == NULL)
  {
    return NULL;
  }

  size_t cap = 1u << 16;
  size_t used = 0;
  uint8_t *buf = malloc(cap);
  while (buf != NULL)
  {
    if (used == cap)
    {
      uint8_t *bigger = cap > SIZE_MAX / 2 ? NULL : realloc(buf, cap * 2);
      if (bigger == NULL)
      {
        free(buf);
        buf = NULL;
        break;
      }
      buf = bigger;
      cap *= 2;
    }

    size_t got = fread(buf + used, 1, cap - used, f);
    used += got;
    if (got == 0)
    {
      if (ferror(f))
      {
        free(buf);
        buf = NULL;
      }
      break;
    }
  }

  fclose(f);
  *len = used;
  return buf;
}

int main(int argc, char *argv[])
{
  if (argc == 1)
  {
    usage(stdout);
    return 0;
  }

  bool summary_only = false;
  int opt;
  while ((opt = getopt(argc, argv, "s")) != -1)
  {
    if (opt == 's')
    {
      summary_only = true;
    }
    else
    {
      usage(stderr);
      return 1;
    }
  }
  if (argc - optind != 1)
  {
    usage(stderr);
    return 1;
  }

  const char *path = argv[optind];
  size_t len = 0;
  uint8_t *data = read_file(path, &len);
  if (data == NULL)
  {
    fprintf(stderr, "error: cannot read %s\n", path);
    return 2;
  }

  int rc = run_report(data, len, summary_only, stdout, stderr);
  free(data);
  return rc;
}
