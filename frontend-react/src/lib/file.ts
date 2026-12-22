/** A saved e-mail rather than a picture; browsers often leave the type of .eml files empty. */
export const isMail = (file: Blob) => !file.type.startsWith('image/')
