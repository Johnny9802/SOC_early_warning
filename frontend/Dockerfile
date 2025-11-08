FROM node:18-alpine

WORKDIR /app

# Install dependencies for better performance
RUN apk add --no-cache libc6-compat

# Copy package files
COPY package*.json ./

# Clean install
RUN rm -rf node_modules package-lock.json && npm install

# Copy application files
COPY . .

# Set environment variables for development
ENV NODE_ENV=development
ENV WATCHPACK_POLLING=true
ENV CHOKIDAR_USEPOLLING=true

# Expose Next.js port
EXPOSE 3000

# Start development server with explicit host binding
CMD ["npm", "run", "dev", "--", "-H", "0.0.0.0"]
