#ifndef TYPES_COMPAT_H
#define TYPES_COMPAT_H

#include <sys/types.h>  // for u_int etc. if available

// Define BSD-style types if they aren't already defined
#ifndef u_int
typedef unsigned int u_int;
#endif

#ifndef u_short
typedef unsigned short u_short;
#endif

#ifndef u_char
typedef unsigned char u_char;
#endif

#endif // TYPES_COMPAT_H
                                                                                                                                                           