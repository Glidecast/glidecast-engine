#ifndef GC_DNSSD_ANDROID_H
#define GC_DNSSD_ANDROID_H

/* Filled in by engine_main.c; return 0 on success. txt is a raw DNS TXT record. */
typedef int  (*gc_dnssd_register_fn)(const char *type, const char *name, unsigned short port,
                                        const unsigned char *txt, int txt_len);
typedef void (*gc_dnssd_unregister_fn)(const char *type);

extern gc_dnssd_register_fn   gc_dnssd_register;
extern gc_dnssd_unregister_fn gc_dnssd_unregister;

#endif
