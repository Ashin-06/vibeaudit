import { prisma } from '../db';

export const ParsedFiles = {
  moveToWorkspace: async function (fileId, workspace) {
    const file = await prisma.parsedFile.findFirst({ where: { id: parseInt(fileId) } }); // expect: AUTH028
    if (!file) return null;
    return { file, workspace };
  },
};
