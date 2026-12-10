#ifndef JNET_EXPORT_H
#define JNET_EXPORT_H

#if defined(_WIN32) && defined(JNET_SHARED)
#  if defined(JNET_BUILD)
#    define JNET_API __declspec(dllexport)
#  else
#    define JNET_API __declspec(dllimport)
#  endif
#elif defined(__GNUC__) && __GNUC__ >= 4
#  define JNET_API __attribute__((visibility("default")))
#else
#  define JNET_API
#endif

#endif /* JNET_EXPORT_H */
